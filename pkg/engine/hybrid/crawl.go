package hybrid

import (
	"bytes"
	"context"
	"crypto/md5"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser/blocker"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/projectdiscovery/utils/errkit"
	mapsutil "github.com/projectdiscovery/utils/maps"
	sliceutil "github.com/projectdiscovery/utils/slice"
	stringsutil "github.com/projectdiscovery/utils/strings"
	urlutil "github.com/projectdiscovery/utils/url"
)

// earlyNavigationError marks an error that stopped a hybrid request before
// browser navigation started, so visit keeps the request pending for resume.
type earlyNavigationError struct {
	err error
}

func (e *earlyNavigationError) Error() string { return e.err.Error() }
func (e *earlyNavigationError) Unwrap() error { return e.err }

func (c *Crawler) navigateRequest(s *common.CrawlSession, request *navigation.Request) (*navigation.Response, error) {
	depth := request.Depth + 1
	response := &navigation.Response{
		Depth:        depth,
		RootHostname: s.Hostname,
	}

	page, err := s.Browser.Context(s.Ctx).Page(proto.TargetCreateTarget{})
	if err != nil {
		return nil, &earlyNavigationError{err: errkit.Wrap(err, "hybrid: could not create target")}
	}
	// Keep the original page reference for cleanup — page.Context() returns a clone,
	// so closing only the clone after timeout would leak the original tab.
	cleanupPage := page
	// sessionPage is bound to the crawl session context so that DOM/HTML
	// operations with fresh timeouts still respect external cancellation.
	sessionPage := page.Context(s.Ctx)
	timeout := time.Duration(c.Options.Options.Timeout) * time.Second
	timeoutCtx, timeoutCancel := context.WithTimeout(s.Ctx, timeout)
	defer timeoutCancel()
	page = sessionPage.Context(timeoutCtx)

	defer func() {
		if err := cleanupPage.Close(); err != nil {
			gologger.Error().Msgf("Error closing page: %v\n", err)
		}
	}()
	extraHeaders := c.addHeadersToPage(page)
	var (
		heldMu sync.Mutex
		held   []*navigation.Request
		share  func()
	)
	enqueue := func(reqs ...*navigation.Request) {
		if c.cookies == nil {
			c.Enqueue(s.Queue, reqs...)
			return
		}
		heldMu.Lock()
		held = append(held, reqs...)
		heldMu.Unlock()
	}
	if c.cookies != nil {
		if err := c.cookies.apply(s.Browser.Context(timeoutCtx)); err != nil {
			gologger.Warning().Msgf("hybrid: could not set shared cookies: %v", err)
		}
		share = c.shareCookies(s)
	}

	if err := runBeforeNavigate(timeoutCtx, c.hooks, sessionPage, request); err != nil {
		return nil, &earlyNavigationError{err: err}
	}
	if share != nil {
		defer func() {
			share()
			heldMu.Lock()
			defer heldMu.Unlock()
			c.Enqueue(s.Queue, held...)
		}()
	}

	// The main frame id separates a blocked top-level document, including one
	// reached through a redirect, from a blocked iframe, which must not hide
	// the page that embeds it.
	var mainFrameID proto.PageFrameID
	if tree, err := (proto.PageGetFrameTree{}).Call(page); err == nil && tree.FrameTree != nil && tree.FrameTree.Frame != nil {
		mainFrameID = tree.FrameTree.Frame.ID
	}
	var blockedDoc atomic.Pointer[navigation.Response]
	// landedDoc is the main-frame document the browser ended up on when the
	// requested URL redirected: the response recorded for the requested URL is
	// the hop, whose status is the redirect's and whose body is empty.
	var landedDoc atomic.Pointer[navigation.Response]
	// oosRedirect holds the in-scope main-document redirect whose target is
	// out of scope: the browser is handed an empty document instead, so the
	// external host is never requested and the redirect itself is the result
	var oosRedirect atomic.Pointer[navigation.Response]
	// disabledRedirect holds the navigated URL's own redirect when redirects
	// are disabled: the request is aborted instead of followed, navigation
	// fails at once, and the redirect itself is the result
	var disabledRedirect atomic.Pointer[navigation.Response]
	var redirectScopeValidator func(u *url.URL) bool
	if c.Options.ScopeManager != nil {
		redirectScopeValidator = func(u *url.URL) bool {
			validated, err := c.Options.ScopeManager.Validate(u, s.Hostname)
			return err == nil && validated
		}
	}

	pageRouter := NewHijack(page)
	patterns := []*proto.FetchRequestPattern{{
		URLPattern:   "*",
		RequestStage: proto.FetchRequestStageResponse,
	}}
	if len(extraHeaders) > 0 || len(c.HostHeaders) > 0 {
		// custom headers are added per request: -H only to hosts in scope,
		// -host-header values only to their own host
		patterns = append(patterns, &proto.FetchRequestPattern{
			URLPattern:   "*",
			RequestStage: proto.FetchRequestStageRequest,
		})
	} else {
		patterns = append(patterns, blocker.Patterns(c.blockedResources)...)
	}
	patterns = append(patterns, blocker.NavigationPattern())
	pageRouter.SetPattern(patterns...)

	xhrRequests := []navigation.Request{}
	// handlerPage is cancelled before waiting on the router, so a body read
	// stuck on a streaming response does not hold the visit open
	handlerPage, cancelHandlers := page.WithCancel()
	waitRouter := pageRouter.Start(func(e *proto.FetchRequestPaused) error {
		if e.ResponseStatusCode == nil && e.ResponseErrorReason == "" {
			inScope := func(u string) bool { return c.ValidateScope(u, s.Hostname) }
			if blocker.IsOutOfScopeNavigation(handlerPage, e, s.URL.String(), inScope) {
				return blocker.Fail(handlerPage, e)
			}
			if slices.Contains(c.blockedResources, e.ResourceType) {
				return blocker.Fail(handlerPage, e)
			}
			if len(extraHeaders) > 0 || len(c.HostHeaders) > 0 {
				return c.continueWithScopedHeaders(handlerPage, e, extraHeaders, s)
			}
			return FetchContinueRequest(handlerPage, e)
		}
		URL, err := urlutil.Parse(e.Request.URL)
		if err != nil {
			return errkit.Wrap(err, "hybrid: could not parse URL")
		}

		headers := make(map[string][]string)
		for _, h := range e.ResponseHeaders {
			headers[h.Name] = []string{h.Value}
		}
		var (
			statusCode     int
			statucCodeText string
		)
		if e.ResponseStatusCode != nil {
			statusCode = *e.ResponseStatusCode
		}
		if e.ResponseStatusText != "" {
			statucCodeText = e.ResponseStatusText
		} else {
			statucCodeText = http.StatusText(statusCode)
		}
		httpreq, err := http.NewRequestWithContext(common.WithRequestMethod(s.Ctx, e.Request.Method), e.Request.Method, URL.String(), strings.NewReader(e.Request.PostData))
		if err != nil {
			return errkit.Wrap(err, "hybrid: could not new request")
		}
		// Note: headers are originally sent using `c.addHeadersToPage` below changes are done so that
		// headers are reflected in request dump
		// Headers, CustomHeaders, and Cookies are present in e.Request.Headers. We need to consider all of them and not only CustomHeaders
		// Otherwise, we will miss headers and output will be inconsistent
		if httpreq != nil {
			for k, v := range e.Request.Headers {
				httpreq.Header.Set(k, v.String())
			}
		}

		requestHeaders := make(map[string][]string)
		for name, value := range e.Request.Headers {
			requestHeaders[name] = []string{value.Str()}
		}

		shouldCapture := func(xhrExtraction bool) bool {
			resourceTypes := []proto.NetworkResourceType{
				proto.NetworkResourceTypeXHR,
				proto.NetworkResourceTypeFetch,
				proto.NetworkResourceTypeScript,
			}

			return xhrExtraction && slices.Contains(resourceTypes, e.ResourceType)
		}

		if shouldCapture(c.Options.Options.XhrExtraction) {
			networkReq := navigation.Request{
				URL:    httpreq.URL.String(),
				Method: httpreq.Method,
				Body:   e.Request.PostData,
			}
			if len(httpreq.Header) > 0 {
				networkReq.Headers = utils.FlattenHeaders(httpreq.Header)
			} else {
				networkReq.Headers = utils.FlattenHeaders(requestHeaders)
			}
			xhrRequests = append(xhrRequests, networkReq)
		}

		// An in-scope main document that redirects to an out-of-scope host:
		// hand the browser an empty document so the external host is never
		// requested, and report the redirect response itself (#2132 for the
		// hybrid engine; the standard engine stops at the redirect).
		if redirectScopeValidator != nil && e.ResourceType == proto.NetworkResourceTypeDocument &&
			e.FrameID == mainFrameID && statusCode >= 300 && statusCode <= 399 {
			if location := headerValue(e.ResponseHeaders, "location"); location != "" {
				if base, err := urlutil.Parse(e.Request.URL); err == nil {
					if ref, err := url.Parse(strings.TrimSpace(location)); err == nil {
						if target := base.ResolveReference(ref); !redirectScopeValidator(target) {
							// canonical keys, so Header.Get("Location") finds a
							// lower-case header the browser reported
							canonical := make(http.Header, len(headers))
							for k, vs := range headers {
								for _, v := range vs {
									canonical.Add(k, v)
								}
							}
							httpresp := &http.Response{
								Proto:      "HTTP/1.1",
								ProtoMajor: 1,
								ProtoMinor: 1,
								StatusCode: statusCode,
								Status:     statucCodeText,
								Header:     canonical,
								Body:       http.NoBody,
								Request:    httpreq,
							}
							// an empty document, so the header parsers
							// (Location) run on the redirect response
							emptyDoc, _ := goquery.NewDocumentFromReader(strings.NewReader(""))
							var rawBytesRequest []byte
							if r, err := retryablehttp.FromRequest(httpreq); err == nil {
								rawBytesRequest, _ = r.Dump()
							} else {
								rawBytesRequest, _ = httputil.DumpRequestOut(httpreq, true)
							}
							rawBytesResponse, _ := httputil.DumpResponse(httpresp, true)
							if stringsutil.EqualFoldAny(request.URL, e.Request.URL, strings.TrimSuffix(e.Request.URL, "/")) {
								request.Raw = string(rawBytesRequest)
							}
							oosRedirect.Store(&navigation.Response{
								Resp:         httpresp,
								Reader:       emptyDoc,
								Depth:        depth,
								RootHostname: s.Hostname,
								StatusCode:   statusCode,
								Headers:      utils.FlattenHeaders(canonical),
								Raw:          string(rawBytesResponse),
							})
							return proto.FetchFulfillRequest{
								RequestID:    e.RequestID,
								ResponseCode: 200,
								ResponseHeaders: []*proto.FetchHeaderEntry{
									{Name: "Content-Type", Value: "text/html"},
								},
								Body: []byte{},
							}.Call(handlerPage)
						}
					}
				}
			}
		}

		// Streaming responses (such as SSE / EventSource or WebSockets) do not
		// complete while the page is alive. Calling FetchGetResponseBody on them
		// blocks CDP until visit timeout. Skip body retrieval and parsing.
		if isStreamingResponse(e.ResourceType, e.ResponseHeaders) {
			return FetchContinueRequest(handlerPage, e)
		}

		// trim trailing /
		normalizedheadlessURL := strings.TrimSuffix(e.Request.URL, "/")
		matchOriginalURL := stringsutil.EqualFoldAny(request.URL, e.Request.URL, normalizedheadlessURL)

		body, _ := FetchGetResponseBody(handlerPage, e)
		parse := c.shouldParse(matchOriginalURL, e.Request.URL, headers, body)
		isBlockedDoc := e.ResourceType == proto.NetworkResourceTypeDocument &&
			e.FrameID == mainFrameID &&
			common.DetectBlock(&http.Response{StatusCode: statusCode, Header: http.Header(headers)}) != ""
		// A repeated subresource has nothing new to enqueue. Skip the body
		// copies, goquery, and fingerprinting. The main document is still
		// recorded so the crawl does not end with "hybrid: response is nil".
		if !matchOriginalURL && !parse && !isBlockedDoc {
			if c.Options.Options.DisableRedirects && statusCode >= 300 && statusCode <= 399 {
				return fetchAbortRequest(handlerPage, e)
			}
			return FetchContinueRequest(handlerPage, e)
		}

		httpresp := &http.Response{
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			StatusCode:    statusCode,
			Status:        statucCodeText,
			Header:        headers,
			Body:          io.NopCloser(bytes.NewReader(body)),
			Request:       httpreq,
			ContentLength: int64(len(body)),
		}

		var rawBytesRequest, rawBytesResponse []byte
		if r, err := retryablehttp.FromRequest(httpreq); err == nil {
			rawBytesRequest, _ = r.Dump()
		} else {
			rawBytesRequest, _ = httputil.DumpRequestOut(httpreq, true)
		}
		rawBytesResponse, _ = httputil.DumpResponse(httpresp, true)

		bodyReader, _ := goquery.NewDocumentFromReader(bytes.NewReader(body))
		var technologies map[string]interface{}
		if c.Options.Wappalyzer != nil {
			fingerprints := c.Options.Wappalyzer.Fingerprint(headers, body)
			technologies = make(map[string]interface{}, len(fingerprints))
			for k := range fingerprints {
				technologies[k] = struct{}{}
			}
		}
		resp := &navigation.Response{
			Resp:          httpresp,
			Body:          string(body),
			Reader:        bodyReader,
			Depth:         depth,
			RootHostname:  s.Hostname,
			Technologies:  mapsutil.GetKeys(technologies),
			StatusCode:    statusCode,
			Headers:       utils.FlattenHeaders(headers),
			Raw:           string(rawBytesResponse),
			ContentLength: httpresp.ContentLength,
			KnowledgeBase: c.Options.BuildKnowledgeBase(string(body), httpreq, httpresp),
		}
		response.ContentLength = resp.ContentLength
		if isBlockedDoc {
			blockedDoc.Store(resp)
		}
		if e.ResourceType == proto.NetworkResourceTypeDocument && e.FrameID == mainFrameID &&
			!matchOriginalURL && !resp.IsRedirect() {
			landedDoc.Store(resp)
		}

		// Rejected main docs still record response metadata so the crawl does
		// not end with "hybrid: response is nil"; only parse/enqueue is suppressed.
		if matchOriginalURL {
			request.Raw = string(rawBytesRequest)
			response = resp
		}

		if parse && !c.StopForBlock(httpresp, e.Request.URL) {
			// The plan decides what this main document leaves the crawl: nothing
			// when the verdict skipped it, and only the ?wsdl probe when it is a
			// classified service answer whose body is an error template.
			skipParse, wsdlOnly := c.PageParsePlan(request, resp, c.PageVerdict(request, resp))
			if !skipParse || wsdlOnly {
				navigationRequests := keepPageRequests(c.Options.Parser.ParseResponse(resp), resp, request.URL, wsdlOnly)
				if !matchOriginalURL {
					// the main document is observed once the visit is over
					c.ObserveDiscoveries(s, navigationRequests)
				}
				enqueue(navigationRequests...)
			}
		}

		// A redirect is not followed when redirects are disabled. Abort it: a
		// request left paused holds the page until the visit times out.
		if c.Options.Options.DisableRedirects && resp.IsRedirect() {
			if matchOriginalURL {
				disabledRedirect.Store(resp)
			}
			return fetchAbortRequest(handlerPage, e)
		}
		return FetchContinueRequest(handlerPage, e)
	})
	routerDone := make(chan struct{})
	go func() {
		defer close(routerDone)
		if err := waitRouter(); err != nil && !errors.Is(err, context.Canceled) {
			gologger.Debug().Msgf("hybrid: request interception ended with an error: %v", err)
		}
	}()
	defer func() {
		// Cancel the streaming body read before disabling fetch, then wait
		// until that handler has returned.
		cancelHandlers()
		if err := pageRouter.Stop(); err != nil {
			gologger.Warning().Msgf("%s\n", err)
		}
		// a handler still running could enqueue links after the visit is
		// marked done, when the queue may already have closed
		<-routerDone
	}()

	navigatedURLs := sliceutil.NewSyncSlice[string]()
	navigatedURLs.Append(request.URL)

	pageCtx, cancelPageEvents := page.WithCancel()
	defer cancelPageEvents()

	// Fetch interception never pauses a WebSocket handshake, so sockets the
	// page opens are only seen through the Network domain.
	webSocketURLs := sliceutil.NewSyncSlice[string]()

	waitFrameEvents := pageCtx.EachEvent(func(e *proto.PageFrameNavigated) {
		if e.Frame.ParentID == "" {
			frameURL := e.Frame.URL
			if frameURL != "" && frameURL != request.URL {
				navigatedURLs.Append(frameURL)
			}
		}
	}, func(e *proto.NetworkWebSocketCreated) {
		webSocketURLs.Append(e.URL)
	})
	go waitFrameEvents()

	// Arm the main-document failure watcher BEFORE navigate (correctness-
	// critical): a watcher installed after Navigate could miss the main
	// request's requestWillBeSent and never learn its requestId. If arming
	// fails, we log and proceed without it — the per-nav timeout still bounds
	// the page exactly as it does today; the fallback simply never fires.
	//
	// Setup CDP calls run on `page` (navigation timeout); the event
	// subscription is parented to the session context so it keeps observing
	// through the DOM/HTML reads, which use fresh timeouts and can outlive the
	// navigation deadline. The deferred stop() ends it when this returns.
	mainDocWatch, watchErr := armMainDocWatcher(page, s.Ctx)
	if watchErr != nil {
		gologger.Warning().Msgf("main-doc failure watcher not armed for %s: %s (navigation still bounded by timeout)", request.URL, watchErr)
	}
	defer func() {
		if mainDocWatch != nil {
			mainDocWatch.stop()
		}
	}()

	// Arm the lifecycle listener before navigate so the event is not missed.
	// Which event we wait for depends on the page-load strategy.
	strategy := c.Options.Options.PageLoadStrategy

	var waitNavigation func()
	switch strategy {
	case "none":
		// no lifecycle wait
	case "domcontentloaded":
		waitNavigation = page.WaitNavigation(proto.PageLifecycleEventNameDOMContentLoaded)
	case "load":
		waitNavigation = page.WaitNavigation(proto.PageLifecycleEventNameLoad)
	case "networkidle":
		waitNavigation = waitAnyLifecycleEvent(page, proto.PageLifecycleEventNameNetworkIdle)
	default:
		waitNavigation = waitAnyLifecycleEvent(page, proto.PageLifecycleEventNameFirstMeaningfulPaint, proto.PageLifecycleEventNameNetworkIdle)
	}

	if err := timeoutCtx.Err(); err != nil {
		return nil, &earlyNavigationError{err: err}
	}
	err = page.Navigate(request.URL)
	if err != nil {
		if redirect := disabledRedirect.Load(); redirect != nil {
			return redirect, nil
		}
		return nil, errkit.Wrap(err, "hybrid: could not navigate target")
	}

	// Race the lifecycle wait against the main-document failure signal. A
	// healthy page completes through the lifecycle event exactly as today; a
	// page whose main document terminally fails (truncated read-until-close,
	// browser block, abort-after-partial) returns the transport failure now
	// instead of blocking to the per-nav timeout. The watcher ONLY signals
	// failure — success stays owned by the lifecycle wait.
	if waitNavigation != nil {
		navDone := make(chan struct{}, 1)
		go func() {
			waitNavigation()
			navDone <- struct{}{}
		}()
	raceLoop:
		for {
			select {
			case <-navDone:
				// Lifecycle event (or ctx-bound unblock) won: fall through to the
				// existing post-nav path unchanged.
				break raceLoop
			case <-mainDocWatch.notifyChan():
				// A failure verdict finalized. Revalidate against current state:
				// a replacement navigation may have superseded it between the
				// finalizer's check and this receive. Stale -> keep waiting.
				// Current -> fast-fail now, before the stability wait, click
				// step, DOM/HTML reads, and the response acceptance check. The
				// loser (waitNavigation goroutine) is bounded by timeoutCtx/page
				// close via the deferred timeoutCancel.
				if docErr := mainDocWatch.failedNow(); docErr != nil {
					return nil, docErr
				}
			case <-timeoutCtx.Done():
				// Per-nav timeout: fall through to the existing path, which checks
				// timeoutCtx.Done() at its next step exactly as today.
				break raceLoop
			}
		}
	}

	// Post-navigation stability wait, strategy-specific
	switch strategy {
	case "none":
		gologger.Debug().Msgf("page-load-strategy=none: skipping stability wait\n")

	case "domcontentloaded":
		waitTime := time.Duration(c.Options.Options.DOMWaitTime) * time.Second
		gologger.Debug().Msgf("page-load-strategy=domcontentloaded: waiting %s for DOM\n", waitTime)
		if err := mainDocWatch.sleepUnlessFailed(timeoutCtx, waitTime); err != nil {
			return nil, err
		}

	case "load":
		gologger.Debug().Msgf("page-load-strategy=load: basic load wait only\n")
		if err := mainDocWatch.sleepUnlessFailed(timeoutCtx, 500*time.Millisecond); err != nil {
			return nil, err
		}

	default:
		timeStable := time.Duration(c.Options.Options.TimeStable) * time.Second

		if timeout < timeStable {
			gologger.Warning().Msgf("timeout is less than time stable, setting time stable to half of timeout to avoid timeout\n")
			timeStable = timeout / 2
			gologger.Warning().Msgf("setting time stable to %s\n", timeStable)
		}

		if timeStable > 0 {
			if err := page.WaitStable(timeStable); err != nil {
				gologger.Warning().Msgf("could not wait for page to be stable: %s\n", err)
			}
		} else {
			gologger.Debug().Msgf("time-stable is non-positive: skipping stability wait\n")
		}
	}

	// A blocked top-level document replaces the page, even when it was reached
	// by redirect. Return it unparsed, so the challenge DOM and its links are
	// never read.
	if oosr := oosRedirect.Load(); oosr != nil {
		return oosr, nil
	}

	if blocked := blockedDoc.Load(); blocked != nil {
		return blocked, nil
	}

	// simulate clicks on links with onclick handlers to discover JS redirects
	select {
	case <-timeoutCtx.Done():
		return nil, timeoutCtx.Err()
	case <-time.After(200 * time.Millisecond):
	}

	maxLinks := c.Options.Options.MaxOnclickLinks
	clickableLinks, err := page.Elements("a[onclick]")
	if maxLinks > 0 && err == nil && len(clickableLinks) > 0 {
		linksToProcess := len(clickableLinks)
		if linksToProcess > maxLinks {
			linksToProcess = maxLinks
		}

		gologger.Debug().Msgf("Found %d clickable links with onclick handlers, processing %d", len(clickableLinks), linksToProcess)

		for idx := 0; idx < linksToProcess; idx++ {
			link := clickableLinks[idx]
			beforeURL, err := page.Info()
			if err != nil {
				gologger.Error().Msgf("Could not get page info: %v", err)
				continue
			}
			beforeURLStr := ""
			if beforeURL != nil {
				beforeURLStr = beforeURL.URL
			}

			// try to click the link using rod's Click method
			clickErr := link.Click(proto.InputMouseButtonLeft, 1)
			if clickErr != nil {
				gologger.Debug().Msgf("Could not click link %d: %v", idx, clickErr)
				continue
			}

			gologger.Debug().Msgf("Clicked onclick link [%d] at URL: %s", idx, beforeURLStr)

			select {
			case <-timeoutCtx.Done():
				return nil, timeoutCtx.Err()
			case <-time.After(1 * time.Second):
			}

			// check if URL changed (indicates redirect occurred)
			currentURL, _ := page.Info()
			if currentURL != nil && currentURL.URL != beforeURLStr {
				gologger.Debug().Msgf("detected navigation to: %s", currentURL.URL)
				navigatedURLs.Append(currentURL.URL)

				if navErr := page.Navigate(request.URL); navErr != nil {
					gologger.Warning().Msgf("Failed to navigate back to %s after onclick redirect: %v", request.URL, navErr)
					if reloadErr := page.Reload(); reloadErr != nil {
						gologger.Error().Msgf("Failed to reload page after navigation error: %v", reloadErr)
						break
					}
				}
				select {
				case <-timeoutCtx.Done():
					return nil, timeoutCtx.Err()
				case <-time.After(500 * time.Millisecond):
				}
			}
		}
	}

	// Attempt to get the full DOM tree for shadow DOM traversal.
	// Use basePage (pre-timeout) with a fresh timeout so that DOM inspection
	// does not share the navigation timeout budget. If it fails (e.g. timeout
	// on complex SPAs), we still proceed with regular page HTML.
	var domResult *proto.DOMGetDocumentResult
	domPage := sessionPage.Timeout(timeout)
	var getDocumentDepth = int(-1)
	getDocument := &proto.DOMGetDocument{Depth: &getDocumentDepth, Pierce: true}
	domResult, domErr := getDocument.Call(domPage)
	if domErr != nil {
		gologger.Warning().Msgf("could not get dom for %s: %s (continuing with page HTML)", request.URL, domErr)
	}

	// Use basePage with a fresh timeout for HTML retrieval so it succeeds
	// even if the navigation or DOM timeout was exhausted.
	body, err := sessionPage.Timeout(timeout).HTML()
	if err != nil {
		return nil, errkit.Wrap(err, "hybrid: could not get html")
	}

	parsed, err := urlutil.Parse(request.URL)
	if err != nil {
		return nil, errkit.Wrap(err, "hybrid: url could not be parsed")
	}

	// Precedence guard: a main document that reached loadingFailed is a
	// transport failure, no artifact — regardless of whatever the async
	// response-stage hijack left in `response`. Keyed on the watcher's recorded
	// failure flag (write-once under the watcher's own lock, which the hijack
	// callback cannot flip), this closes the silent "partial-as-complete" store
	// for a page whose main document failed after waitNavigation returned (e.g.
	// via the per-nav timeout) rather than via the race above.
	if mainDocWatch != nil {
		if docErr := mainDocWatch.settledFailure(s.Ctx); docErr != nil {
			return nil, docErr
		}
	}

	if response == nil || response.Resp == nil {
		// err is guaranteed to be nil, due to previous checks.
		return nil, errors.New("hybrid: response is nil")
	}
	response.Resp.Request.URL = parsed.URL

	// The document the browser landed on is the one that was served. The status
	// is kept beside the recorded one rather than over it: the response for the
	// requested URL is the redirect, and that is what the crawl reports.
	if landed := landedDoc.Load(); landed != nil {
		response.DocumentStatus = landed.StatusCode
	}

	// Create a copy of interpolated shadow DOM elements and parse them separately
	if domResult != nil && domResult.Root != nil {
		// Traverse twice. The escaped markup goes to the goquery reader so an
		// attribute value cannot inject elements into the document the link
		// parsers read. The body keeps the decoded values, because the regex
		// endpoint parser scans it verbatim and an escaped &amp; would
		// truncate the extracted endpoint at the semicolon.
		var htmlBuilder, bodyBuilder strings.Builder
		traverseDOMNode(domResult.Root, &htmlBuilder, true)
		traverseDOMNode(domResult.Root, &bodyBuilder, false)

		responseCopy := *response
		responseCopy.Body = bodyBuilder.String()

		// The shadow DOM is part of the document the browser rendered, so the
		// verdict is taken on that document: the intercepted body is the source
		// the page was served as, and a page a script built says nothing about
		// what is on it from there. The synthesized body is a fragment and no
		// longer carries the title, so the rendered document is what is read.
		rendered := *response
		rendered.Body = body
		shadowVerdict := c.PageVerdict(request, &rendered)
		shadowSkip, _ := c.PageParsePlan(request, &rendered, shadowVerdict)

		responseCopy.Reader, _ = goquery.NewDocumentFromReader(strings.NewReader(htmlBuilder.String()))
		if responseCopy.Reader != nil && !c.StopForBlock(response.Resp, request.URL) && !shadowSkip {
			navigationRequests := c.Options.Parser.ParseResponse(&responseCopy)
			enqueue(navigationRequests...)
		}
	}

	// The rendered body is classified again before its result is written, so a
	// sign-in wall flag from the intercepted body must not hide its forms.
	setRenderedBody(response, body)
	response.BodyIsUTF8 = true
	if response.Reader != nil {
		response.Reader.Url, _ = url.Parse(request.URL)
		if c.Options.Options.FormExtraction {
			extractPageForms(response)
		}
	}

	response.Reader, err = goquery.NewDocumentFromReader(strings.NewReader(response.Body))
	if err != nil {
		return nil, errkit.Wrap(err, "hybrid: could not parse html")
	}

	response.XhrRequests = xhrRequests

	// enqueue JS-triggered navigation URLs that were detected
	navigatedURLs.Each(func(i int, navURL string) error {
		if navURL != request.URL {
			parsed, err := urlutil.Parse(navURL)
			if err == nil {
				navReq := &navigation.Request{
					URL:          parsed.String(),
					Depth:        depth,
					RootHostname: s.Hostname,
				}
				enqueue(navReq)
				gologger.Debug().Msgf("enqueued JS navigation: %s", navURL)
			}
		}
		return nil
	})
	webSocketURLs.Each(func(_ int, wsURL string) error {
		enqueue(&navigation.Request{
			Method:       http.MethodGet,
			URL:          wsURL,
			Depth:        depth,
			RootHostname: s.Hostname,
			Source:       request.URL,
			Tag:          "websocket",
			Attribute:    "url",
		})
		return nil
	})

	// AfterLoad gets its own timeout, like the DOM and HTML reads above:
	// timeoutCtx is the navigation's budget and may be nearly spent by now.
	hookCtx, hookCancel := context.WithTimeout(s.Ctx, timeout)
	defer hookCancel()
	if err := runAfterLoad(hookCtx, c.hooks, sessionPage, request, response); err != nil {
		return nil, err
	}

	return response, nil
}

func (c *Crawler) shareCookies(s *common.CrawlSession) func() {
	read := func() (map[cookieKey]*proto.NetworkCookie, error) {
		ctx, cancel := context.WithTimeout(s.Ctx, 5*time.Second)
		defer cancel()
		return browserCookies(s.Browser.Context(ctx))
	}
	before, err := read()
	if err != nil {
		gologger.Warning().Msgf("hybrid: could not read cookies: %v", err)
		return func() {}
	}
	return func() {
		after, err := read()
		if err != nil {
			gologger.Warning().Msgf("hybrid: could not read cookies: %v", err)
			return
		}
		c.cookies.record(before, after)
	}
}

// errMainDocumentFailed is the named sentinel returned when the main document's
// request terminally failed (Network.loadingFailed) so the configured lifecycle
// event can never fire. It is a transport failure: our wrapper classifies the
// returned error via isTransportFailure → no artifact, the same class the
// per-nav timeout produces today, reached promptly instead of at the timeout.
var errMainDocumentFailed = errors.New("hybrid: main document request failed")

// MainDocumentError is the error a hybrid navigation returns when its main
// document terminally failed. errors.Is(err, errMainDocumentFailed) holds for
// it, and its text starts with the sentinel's.
type MainDocumentError struct {
	// Reason is the CDP errorText or blockedReason of the failure.
	Reason string
	// URL is the failed document, after any redirects. It is set only when a
	// response head for that request arrived from the network and no cache or
	// service worker served it, so the failure is known to belong to an
	// exchange that reached the server (for example a body cut off mid-way).
	// It is empty for a failure before any response, such as a refused
	// connection, where the requested URL is all there is to report.
	URL string
}

// Error returns "<sentinel>: <reason>", followed by " (document <url>)" when
// the failed document is known. The error is written to output as text, so
// the URL is part of it.
func (e *MainDocumentError) Error() string {
	reason := e.Reason
	if reason == "" {
		reason = "loadingFailed"
	}
	if e.URL == "" {
		return fmt.Sprintf("%s: %s", errMainDocumentFailed, reason)
	}
	return fmt.Sprintf("%s: %s (document %s)", errMainDocumentFailed, reason, e.URL)
}

// Unwrap returns the main-document sentinel.
func (e *MainDocumentError) Unwrap() error { return errMainDocumentFailed }

// mainDocSettleWindow is the short grace after the main document's
// loadingFailed before a failure verdict finalizes, letting an immediately
// superseding top-frame navigation (a client-side redirect / re-nav with a new
// requestId) replace it first. It only ever delays a FAILURE verdict; it never
// touches a successful page.
const mainDocSettleWindow = 250 * time.Millisecond

// mainDocWatcher is the rod/CDP I/O layer that drives the pure mainDocNav state
// machine. It subscribes to Network.requestWillBeSent / loadingFailed /
// loadingFinished on one page, maps each event onto the state machine's plain-
// struct methods under a mutex, and signals `notify` each time a failure verdict
// is finalized after the settle window. Consumers must revalidate with
// failedNow(): a notification can be stale by the time it is received.
//
// It is self-contained (rod/CDP only). The correlation logic lives in the
// mainDocNav state machine below.
type mainDocWatcher struct {
	mainFrameID proto.PageFrameID

	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	nav     mainDocNav
	failGen int
	reason  string
	// failedAt is when the currently pending failure was observed; the
	// acceptance check waits until failedAt+mainDocSettleWindow before judging.
	failedAt time.Time

	// docURL is the current URL of each main-document request id; a redirect
	// hop overwrites it with the hop's URL. Only ids in docURL are tracked by
	// netHead and cached.
	docURL map[string]string
	// netHead records that a response head for the id arrived from the
	// network (not a service worker, the disk cache or the prefetch cache).
	netHead map[string]bool
	// cached records that the id was served from a cache at any point. It is
	// sticky, cleared only by a redirect hop of that id (a new request).
	cached map[string]bool
	// failedURL is the document URL named by the current failure: set only
	// when a network response head arrived for the failed request and it was
	// never served from cache, else "". Recomputed on every fresh failure.
	failedURL string

	// notify carries "a failure verdict finalized; recheck failedNow()". It is
	// buffered (1) with a non-blocking send so the finalizer never blocks and
	// coalesced notifications are harmless; it is never closed, so a stale
	// notification consumed by a waiter does not poison later waits.
	notify chan struct{}
}

// armMainDocWatcher enables the Network domain, reads the main frame id, and
// installs the subscription — all BEFORE the caller navigates. It returns an
// error (never a silent empty watcher) so a failure to arm is logged, not
// mistaken for "no failure observed".
func armMainDocWatcher(page *rod.Page, parent context.Context) (*mainDocWatcher, error) {
	if page == nil {
		return nil, errors.New("hybrid: cannot arm main-doc watcher: no page")
	}
	if err := (proto.NetworkEnable{}).Call(page); err != nil {
		return nil, fmt.Errorf("hybrid: enable CDP Network domain: %w", err)
	}
	tree, err := (proto.PageGetFrameTree{}).Call(page)
	if err != nil {
		return nil, fmt.Errorf("hybrid: read page frame tree: %w", err)
	}
	if tree.FrameTree == nil || tree.FrameTree.Frame == nil {
		return nil, errors.New("hybrid: page frame tree has no main frame")
	}

	subCtx, cancel := context.WithCancel(parent)
	w := &mainDocWatcher{
		mainFrameID: tree.FrameTree.Frame.ID,
		ctx:         subCtx,
		cancel:      cancel,
		notify:      make(chan struct{}, 1),
		docURL:      map[string]string{},
		netHead:     map[string]bool{},
		cached:      map[string]bool{},
	}
	// EachEvent hands back a BLOCKING consume loop bound to subCtx; cancelling
	// subCtx (stop, or the parent timeout) tears the subscription down.
	consume := page.Context(subCtx).EachEvent(
		w.onRequestWillBeSent,
		w.onResponseReceived,
		w.onServedFromCache,
		w.onLoadingFailed,
		w.onLoadingFinished,
		w.onFrameNavigated,
	)
	go consume()
	return w, nil
}

// onRequestWillBeSent maps a CDP request event onto the state machine. The main
// document is discriminated reliably by requestId == loaderId on a main-frame
// Document request: subresources share the main frame id and loaderId
// but carry their OWN requestId, so requestId == loaderId is false for them.
// A redirect continuation reuses the same requestId with redirectResponse set.
func (w *mainDocWatcher) onRequestWillBeSent(e *proto.NetworkRequestWillBeSent) {
	isMainDoc := e.Type == proto.NetworkResourceTypeDocument &&
		e.FrameID == w.mainFrameID &&
		string(e.RequestID) == string(e.LoaderID)
	id := string(e.RequestID)
	w.mu.Lock()
	_, tracked := w.docURL[id]
	if e.RedirectResponse != nil && tracked {
		// A redirect hop is a new request under the same id: its URL replaces
		// the previous hop's, and the previous hop's response head and cache
		// marks say nothing about it.
		delete(w.netHead, id)
		delete(w.cached, id)
	}
	if (isMainDoc || (e.RedirectResponse != nil && tracked)) && e.Request != nil {
		w.docURL[id] = e.Request.URL
	}
	w.nav.onRequestWillBeSent(id, isMainDoc, e.RedirectResponse != nil)
	w.mu.Unlock()
}

// onResponseReceived records whether a tracked main document's response head
// came from the network. A head served by a service worker, the disk cache or
// the prefetch cache marks the id cached instead.
func (w *mainDocWatcher) onResponseReceived(e *proto.NetworkResponseReceived) {
	id := string(e.RequestID)
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, tracked := w.docURL[id]; !tracked {
		return
	}
	if e.Response != nil && (e.Response.FromServiceWorker || e.Response.FromDiskCache || e.Response.FromPrefetchCache) {
		w.cached[id] = true
		return
	}
	w.netHead[id] = true
}

// onServedFromCache marks a tracked main document as served from cache. The
// mark is sticky: a later network-looking head does not clear it.
func (w *mainDocWatcher) onServedFromCache(e *proto.NetworkRequestServedFromCache) {
	id := string(e.RequestID)
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, tracked := w.docURL[id]; !tracked {
		return
	}
	w.cached[id] = true
}

// onLoadingFailed records a failure and, when it freshly fails the watched main
// document, arms a settle timer guarded by a generation so a superseding
// navigation (or a later distinct failure) cannot be finalized by a stale timer.
func (w *mainDocWatcher) onLoadingFailed(e *proto.NetworkLoadingFailed) {
	w.mu.Lock()
	before := w.nav.failed
	w.nav.onLoadingFailed(string(e.RequestID))
	if !before && w.nav.failed {
		if e.ErrorText != "" {
			w.reason = e.ErrorText
		} else if e.BlockedReason != "" {
			w.reason = string(e.BlockedReason)
		} else {
			w.reason = "loadingFailed"
		}
		// Name the failed document only when a network response head shows
		// the request reached the server and no cache served it.
		w.failedURL = ""
		if id := w.nav.watched; w.netHead[id] && !w.cached[id] {
			w.failedURL = w.docURL[id]
		}
		w.failGen++
		gen := w.failGen
		w.failedAt = time.Now()
		w.mu.Unlock()
		go w.finalizeAfter(gen)
		return
	}
	w.mu.Unlock()
}

// onLoadingFinished retires the watched main document from failure-watching.
func (w *mainDocWatcher) onLoadingFinished(e *proto.NetworkLoadingFinished) {
	w.mu.Lock()
	w.nav.onLoadingFinished(string(e.RequestID))
	w.mu.Unlock()
}

// onFrameNavigated reports a main-frame commit to the state machine: the
// document named by the frame's loaderId is now what the page displays, which
// promotes a pending candidate navigation to the watched document. A
// navigation that never commits (a download, a 204) never reaches here.
func (w *mainDocWatcher) onFrameNavigated(e *proto.PageFrameNavigated) {
	if e.Frame == nil || e.Frame.ParentID != "" || e.Frame.ID != w.mainFrameID {
		return
	}
	w.mu.Lock()
	w.nav.onCommitted(string(e.Frame.LoaderID))
	w.mu.Unlock()
}

// finalizeAfter waits the settle window, then finalizes a failure verdict IFF
// this is still the current failure generation (not superseded or overtaken).
func (w *mainDocWatcher) finalizeAfter(gen int) {
	if mainDocSettleWindow > 0 {
		select {
		case <-w.ctx.Done():
			return
		case <-time.After(mainDocSettleWindow):
		}
	}
	w.mu.Lock()
	if w.failGen != gen {
		w.mu.Unlock()
		return
	}
	w.nav.settleElapsed()
	v := w.nav.verdict()
	w.mu.Unlock()
	if v == mdFailed {
		select {
		case w.notify <- struct{}{}:
		default:
		}
	}
}

// notifyChan returns the failure-notification channel, or nil (blocks forever
// in a select) when no watcher is armed.
func (w *mainDocWatcher) notifyChan() <-chan struct{} {
	if w == nil {
		return nil
	}
	return w.notify
}

// failedNow revalidates a notification against current state: true only if
// the watched main document's failure is finalized and not since superseded or
// retired, as a *MainDocumentError; nil otherwise. The verdict, reason and
// URL are read under one hold of the lock, so they always belong to the
// failure reported: a replacement navigation that fails in between cannot
// lend its reason or URL to the earlier verdict. Safe on a nil watcher.
func (w *mainDocWatcher) failedNow() *MainDocumentError {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.nav.verdict() != mdFailed {
		return nil
	}
	return w.errorLocked()
}

// sleepUnlessFailed waits d, returning a *MainDocumentError early if a
// revalidated main-document failure is signalled meanwhile. Stale
// notifications are ignored and the wait resumes for the remaining time. It
// returns nil when d elapses or ctx ends (the caller's next step handles ctx
// exactly as before). On a nil watcher it is a plain ctx-aware sleep.
func (w *mainDocWatcher) sleepUnlessFailed(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			return nil
		case <-ctx.Done():
			return nil
		case <-w.notifyChan():
			if docErr := w.failedNow(); docErr != nil {
				return docErr
			}
		}
	}
}

// settledFailure is the acceptance-point check: it reports whether the watched
// main document failed and was neither superseded nor retired, honouring the
// same settle window the race uses. A failure observed less than
// mainDocSettleWindow ago is waited out (so an immediately superseding
// navigation can still replace it) and then re-checked against current state;
// a replacement that itself fails restarts the wait for its own window. If ctx
// ends during the wait, the observed failure stands: it was real, and the
// crawl is ending anyway.
func (w *mainDocWatcher) settledFailure(ctx context.Context) *MainDocumentError {
	for {
		w.mu.Lock()
		pending := w.nav.failed && !w.nav.finished
		docErr := w.errorLocked()
		remaining := time.Until(w.failedAt.Add(mainDocSettleWindow))
		w.mu.Unlock()
		if !pending {
			return nil
		}
		if remaining <= 0 {
			return docErr
		}
		select {
		case <-ctx.Done():
			return docErr
		case <-time.After(remaining):
		}
	}
}

// errorLocked builds the error for the current failure from the CDP
// errorText/blockedReason and the failed document URL. The caller holds w.mu.
func (w *mainDocWatcher) errorLocked() *MainDocumentError {
	reason := w.reason
	if reason == "" {
		reason = "loadingFailed"
	}
	return &MainDocumentError{Reason: reason, URL: w.failedURL}
}

// stop tears down the subscription and its settle goroutines.
func (w *mainDocWatcher) stop() {
	if w.cancel != nil {
		w.cancel()
	}
}

// addHeadersToPage applies the user agent override to the page and returns the
// other custom headers. They are not set page-wide, which would send them to
// every third-party host the page loads; see continueWithScopedHeaders.
func (c *Crawler) addHeadersToPage(page *rod.Page) map[string]string {
	if len(c.Headers) == 0 {
		return nil
	}

	extra := make(map[string]string)
	for k, v := range c.Headers {
		switch {
		case stringsutil.EqualFoldAny(k, "User-Agent"):
			userAgentParams := &proto.NetworkSetUserAgentOverride{
				UserAgent: v,
			}
			if err := page.SetUserAgent(userAgentParams); err != nil {
				gologger.Error().Msgf("headless: could not set user agent: %v", err)
			}
		default:
			extra[k] = v
		}
	}
	return extra
}

// continueWithScopedHeaders resumes a request-stage pause and adds the -H
// headers only to requests the crawl scope admits, as the standard engine
// does, and to the seed's own origin, so URL patterns (-cs, -cos) do not strip
// them from the target's own scripts and API calls. The -host-header values go
// to every request for their host, in scope or not.
func (c *Crawler) continueWithScopedHeaders(page *rod.Page, e *proto.FetchRequestPaused, extra map[string]string, s *common.CrawlSession) error {
	if !utils.SameOrigin(s.URL.String(), e.Request.URL) && !c.ValidateScope(e.Request.URL, s.Hostname) {
		extra = nil
	}
	extra = utils.WithHostHeaders(extra, c.HostHeaders.For(e.Request.URL), networkHeadersToMap(e.Request.Headers))
	if len(extra) == 0 {
		return FetchContinueRequest(page, e)
	}
	entries := make([]*proto.FetchHeaderEntry, 0, len(e.Request.Headers)+len(extra))
	for k, v := range extra {
		entries = append(entries, &proto.FetchHeaderEntry{Name: k, Value: v})
	}
	for k, v := range e.Request.Headers {
		if _, overridden := lookupFold(extra, k); overridden {
			continue
		}
		entries = append(entries, &proto.FetchHeaderEntry{Name: k, Value: v.Str()})
	}
	err := proto.FetchContinueRequest{RequestID: e.RequestID, Headers: entries}.Call(page)
	if err == nil {
		return nil
	}
	// Chrome refuses some overrides, such as Host. A request left paused would
	// stall the navigation until it times out, so retry without the Host
	// override, then as the page built it.
	kept := entries[:0:0]
	for _, entry := range entries {
		if !strings.EqualFold(entry.Name, "Host") {
			kept = append(kept, entry)
		}
	}
	if len(kept) != len(entries) {
		gologger.Warning().Msgf("hybrid: could not add custom headers to %s, retrying without the Host header: %v", e.Request.URL, err)
		if err := (proto.FetchContinueRequest{RequestID: e.RequestID, Headers: kept}).Call(page); err == nil {
			return nil
		}
	} else {
		gologger.Warning().Msgf("hybrid: could not add custom headers to %s, retrying without custom headers: %v", e.Request.URL, err)
	}
	return FetchContinueRequest(page, e)
}

func networkHeadersToMap(existing proto.NetworkHeaders) map[string]string {
	if len(existing) == 0 {
		return nil
	}
	out := make(map[string]string, len(existing))
	for name, value := range existing {
		out[name] = value.Str()
	}
	return out
}

func lookupFold(m map[string]string, key string) (string, bool) {
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

// traverseDOMNode performs traversal of node completely building a pseudo-HTML
// from it including the Shadow DOM, Pseudo elements and other children.
//
// TODO: Remove this method when we implement human-like browser navigation
// which will anyway use browser APIs to find elements instead of goquery
// where they will have shadow DOM information.
func traverseDOMNode(node *proto.DOMNode, builder *strings.Builder, escapeAttr bool) {
	buildDOMFromNode(node, builder, escapeAttr)
	if node.TemplateContent != nil {
		traverseDOMNode(node.TemplateContent, builder, escapeAttr)
	}
	if node.ContentDocument != nil {
		traverseDOMNode(node.ContentDocument, builder, escapeAttr)
	}
	for _, children := range node.Children {
		traverseDOMNode(children, builder, escapeAttr)
	}
	for _, shadow := range node.ShadowRoots {
		traverseDOMNode(shadow, builder, escapeAttr)
	}
	for _, pseudo := range node.PseudoElements {
		traverseDOMNode(pseudo, builder, escapeAttr)
	}
}

const (
	elementNode = 1
)

var knownElements = map[string]struct{}{
	"a": {}, "applet": {}, "area": {}, "audio": {}, "base": {}, "blockquote": {}, "body": {}, "button": {}, "embed": {}, "form": {}, "frame": {}, "html": {}, "iframe": {}, "img": {}, "import": {}, "input": {}, "isindex": {}, "link": {}, "meta": {}, "object": {}, "script": {}, "svg": {}, "table": {}, "video": {},
}

func buildDOMFromNode(node *proto.DOMNode, builder *strings.Builder, escapeAttr bool) {
	if node.NodeType != elementNode {
		return
	}
	if _, ok := knownElements[node.LocalName]; !ok {
		return
	}
	builder.WriteRune('<')
	builder.WriteString(node.LocalName)
	builder.WriteRune(' ')
	if len(node.Attributes) > 0 {
		for i := 0; i < len(node.Attributes); i = i + 2 {
			builder.WriteString(node.Attributes[i])
			builder.WriteRune('=')
			builder.WriteString("\"")
			// Markup that is parsed back into a document must escape the
			// value so a quote or tag inside it cannot break out and inject
			// elements. The raw traversal keeps the decoded value for the
			// regex endpoint parser.
			if escapeAttr {
				builder.WriteString(html.EscapeString(node.Attributes[i+1]))
			} else {
				builder.WriteString(node.Attributes[i+1])
			}
			builder.WriteString("\"")
			builder.WriteRune(' ')
		}
	}
	builder.WriteRune('>')
	builder.WriteString("</")
	builder.WriteString(node.LocalName)
	builder.WriteRune('>')
}

// subresourceParseHeaders are the response headers that change what the
// parsers extract from an otherwise identical body.
var subresourceParseHeaders = []string{"Content-Location", "Content-Type", "Link", "Location", "Refresh"}

// shouldParse reports whether a hijacked response is parsed for new links.
// Page-similarity applies only to the main document, and that check is the
// body alone. A subresource is parsed once for the same request URL, body,
// and subresourceParseHeaders, so a shared script is not parsed on every
// page. The same bytes at another URL, or with different headers, are parsed
// again. An empty body is always parsed, so redirect headers still apply.
// Unqueried .asmx and .svc responses skip content filtering, since their
// ?wsdl probe reads only the URL.
func (c *Crawler) shouldParse(isMainDoc bool, reqURL string, headers map[string][]string, body []byte) bool {
	if !isMainDoc {
		if c.Options.Options.DisableUniqueFilter || len(body) == 0 {
			return true
		}
		return c.Options.UniqueFilter.UniqueContent(subresourceIdentity(reqURL, headers, body))
	}
	if parsed, err := url.Parse(reqURL); err == nil && parsed.RawQuery == "" && utils.IsSOAPServicePath(parsed.Path) {
		return true
	}
	if !c.Options.Options.DisableUniqueFilter && len(body) > 0 && !c.Options.UniqueFilter.UniqueContent(body) {
		return false
	}
	return c.Options.ContentSimilarity == nil || c.Options.ContentSimilarity.Accept(body)
}

// subresourceIdentity is a digest of the inputs ParseResponse reads for a
// subresource. Hashing the parts avoids copying the body into one buffer.
func subresourceIdentity(reqURL string, headers map[string][]string, body []byte) []byte {
	h := md5.New()
	_, _ = io.WriteString(h, reqURL)
	_, _ = h.Write([]byte{0})
	for _, name := range subresourceParseHeaders {
		_, _ = io.WriteString(h, name)
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, headerValues(headers, name))
		_, _ = h.Write([]byte{0})
	}
	_, _ = h.Write(body)
	return h.Sum(nil)
}

func headerValues(headers map[string][]string, name string) string {
	if len(headers) == 0 {
		return ""
	}
	for _, key := range []string{name, http.CanonicalHeaderKey(name), strings.ToLower(name)} {
		if values, ok := headers[key]; ok {
			return strings.Join(values, ",")
		}
	}
	for key, values := range headers {
		if strings.EqualFold(key, name) {
			return strings.Join(values, ",")
		}
	}
	return ""
}

// waitAnyLifecycleEvent is rod's Page.WaitNavigation for several events.
// Small or blank pages never fire FirstMeaningfulPaint, so waiting on it
// alone stalls until the request times out. Unlike rod, it only accepts the
// main frame's events from the next navigation: enabling lifecycle events
// replays the current document's networkIdle, and iframes fire their own.
func waitAnyLifecycleEvent(page *rod.Page, names ...proto.PageLifecycleEventName) func() {
	_ = proto.PageSetLifecycleEventsEnabled{Enabled: true}.Call(page)
	var loader proto.NetworkLoaderID
	wait := page.EachEvent(func(e *proto.PageLifecycleEvent) bool {
		if e.FrameID != page.FrameID {
			return false
		}
		if e.Name == proto.PageLifecycleEventNameInit {
			loader = e.LoaderID
			return false
		}
		return loader != "" && e.LoaderID == loader && slices.Contains(names, e.Name)
	})
	return func() {
		wait()
		_ = proto.PageSetLifecycleEventsEnabled{Enabled: false}.Call(page)
	}
}

// isStreamingResponse reports whether a paused response is a streaming protocol
// (such as EventSource/SSE or WebSocket) or streaming Content-Type where calling
// FetchGetResponseBody blocks waiting for EOF until timeout.
func isStreamingResponse(resourceType proto.NetworkResourceType, headers []*proto.FetchHeaderEntry) bool {
	if resourceType == proto.NetworkResourceTypeEventSource || resourceType == proto.NetworkResourceTypeWebSocket {
		return true
	}
	for _, h := range headers {
		if strings.EqualFold(h.Name, "content-type") {
			ct := strings.ToLower(h.Value)
			if strings.Contains(ct, "text/event-stream") ||
				strings.Contains(ct, "application/stream+json") ||
				strings.Contains(ct, "application/x-ndjson") {
				return true
			}
		}
	}
	return false
}

// mainDocNav is a pure, dependency-free correlation state machine that decides
// whether a hybrid-crawl main-document request has terminally FAILED. It never
// decides success — a healthy page is owned by the concurrent lifecycle-event
// wait.
//
// It is fed plain-struct events mapped from CDP by the I/O layer and models
// CDP's actual redirect semantics: a redirect REUSES the same requestId (with
// redirectResponse set), while a brand-new main-frame Document request is a
// replacement navigation that re-points the watch and discards any pending
// failure from the document the page navigated away from.
//
// Once the watched document has FINISHED, a new main-frame Document request no
// longer re-points the watch on its own: it becomes a candidate, and only its
// commit (onCommitted, from a main-frame frameNavigated carrying its loaderId)
// makes it the watched document. A navigation that never commits — a download
// (Content-Disposition: attachment), a 204, an aborted click — therefore cannot
// reject the page that is actually displayed.
type mainDocNav struct {
	// watched is the requestId of the main document currently being tracked.
	// Empty until the initial main document's requestWillBeSent is observed.
	watched string
	// captured is true once the initial main document has been identified.
	captured bool
	// failed is true when loadingFailed was observed on the watched request and
	// has not since been superseded by a replacement navigation or retired by a
	// loadingFinished.
	failed bool
	// finished is true when loadingFinished was observed on the watched request:
	// a terminal success that makes a later loadingFailed on that id a no-op.
	finished bool
	// settleDone records that the post-failure settle window has elapsed, so a
	// superseding navigation no longer has a chance to replace the failure.
	settleDone bool
	// candidate is the requestId of a main-frame Document request that started
	// after the watched document finished and has not committed yet. Its
	// failures are ignored; onCommitted promotes it to watched.
	candidate string
}

// mdVerdict is the finalized decision the I/O layer consults.
type mdVerdict int

const (
	// mdPending means there is no terminal failure to report: the watcher stays
	// silent and the lifecycle-event wait / per-nav timeout governs as today.
	mdPending mdVerdict = iota
	// mdFailed means the final main document terminally failed: fast-fail now.
	mdFailed
)

// onRequestWillBeSent tracks the main document across redirects and replacement
// navigations.
//
//   - isMainDoc is the I/O layer's reliable "this is THE main document" signal:
//     for the initial request it is requestId == the loaderId returned by
//     Page.navigate; for a replacement it is a main-frame type:Document request.
//     frameId+type alone does not discriminate the main document from same-frame
//     subresources, so the I/O layer resolves isMainDoc and passes it.
//   - hasRedirectResponse marks a redirect continuation, which REUSES the
//     watched requestId; it must not be mistaken for a replacement navigation.
func (m *mainDocNav) onRequestWillBeSent(reqID string, isMainDoc bool, hasRedirectResponse bool) {
	if reqID == "" {
		return
	}
	// A redirect continuation reuses the watched requestId: keep watching it,
	// regardless of how the I/O layer classified this hop.
	if m.captured && reqID == m.watched && hasRedirectResponse {
		return
	}
	// Likewise a redirect hop of the uncommitted candidate stays the candidate.
	if m.candidate != "" && reqID == m.candidate && hasRedirectResponse {
		return
	}
	if !isMainDoc {
		return
	}
	// Initial capture of the main document.
	if !m.captured {
		m.watched = reqID
		m.captured = true
		return
	}
	// Same request id, no redirect marker: nothing changes.
	if reqID == m.watched {
		return
	}
	// The watched document already finished, so it is what the page displays.
	// The new request replaces it only if it commits (onCommitted); until then
	// it is a candidate whose failures cannot reject the displayed page.
	if m.finished {
		m.candidate = reqID
		return
	}
	// A NEW main-frame Document request is a replacement navigation: re-point to
	// it and discard any pending failure from the document we navigated away
	// from, so the watcher only ever reports the FINAL main document's failure.
	m.watched = reqID
	m.failed = false
	m.finished = false
	m.settleDone = false
	m.candidate = ""
}

// onCommitted is fed the loaderId of a main-frame frameNavigated: the document
// that loaderId names is now what the page displays. If it is the pending
// candidate, the candidate becomes the watched document with fresh state, so
// a failure from here on counts. Any other loaderId is a no-op.
func (m *mainDocNav) onCommitted(loaderID string) {
	if loaderID == "" || loaderID != m.candidate {
		return
	}
	m.watched = m.candidate
	m.candidate = ""
	m.failed = false
	m.finished = false
	m.settleDone = false
}

// onLoadingFailed records a terminal failure of the watched main document. A
// failure that arrives after loadingFinished is ignored (terminal precedence).
func (m *mainDocNav) onLoadingFailed(reqID string) {
	// An uncommitted candidate that fails never replaced the displayed page.
	if m.candidate != "" && reqID == m.candidate {
		m.candidate = ""
		return
	}
	if !m.captured || reqID != m.watched || m.finished {
		return
	}
	m.failed = true
	m.settleDone = false
}

// onLoadingFinished retires the watched main document from failure-watching. It
// is NOT a success signal to act on; it only guarantees a later loadingFailed on
// that id cannot fire, because a finished main document means the lifecycle
// event is coming and the concurrent wait will complete the page.
func (m *mainDocNav) onLoadingFinished(reqID string) {
	if !m.captured || reqID != m.watched {
		return
	}
	m.finished = true
	m.failed = false
	m.settleDone = false
}

// settleElapsed marks that the settle window after a failure has passed, letting
// a verdict finalize. It is a no-op unless a failure is currently pending.
func (m *mainDocNav) settleElapsed() {
	if m.failed && !m.finished {
		m.settleDone = true
	}
}

// verdict is the finalized decision: mdFailed only when a failure was observed,
// not retired by a finish, not superseded by a replacement, and the settle
// window has elapsed. Otherwise mdPending — the watcher never signals success.
func (m *mainDocNav) verdict() mdVerdict {
	if m.failed && !m.finished && m.settleDone {
		return mdFailed
	}
	return mdPending
}

// headerValue returns the first value of a paused response's header,
// case-insensitively, or "" when the header is absent.
func headerValue(headers []*proto.FetchHeaderEntry, name string) string {
	for _, h := range headers {
		if h != nil && strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// setRenderedBody replaces the intercepted body with the browser's rendered
// HTML and clears a sign-in wall flag set from the intercepted body. The
// rendered document is classified again before its result is written.
func setRenderedBody(response *navigation.Response, body string) {
	response.Body = body
	response.SkipForms = false
}

// extractPageForms adds the forms of the rendered document to response, unless
// the page plan marked it as a sign-in wall whose form is not written out.
func extractPageForms(response *navigation.Response) {
	if response.SkipForms {
		return
	}
	response.Forms = append(response.Forms, utils.ParseFormFields(response.Reader)...)
}

// keepPageRequests narrows what a main document hands the crawl. A classified
// .asmx or .svc answer whose body is an error template leaves only its ?wsdl
// probe: the probe is built from the URL the response came from, while the
// links the error template carries are not the site's.
func keepPageRequests(requests []*navigation.Request, resp *navigation.Response, requestedURL string, wsdlOnly bool) []*navigation.Request {
	if !wsdlOnly {
		return requests
	}
	// The probe is built from the URL the response came from, which is the URL
	// after any redirect the client followed, not the URL that was asked for.
	source := requestedURL
	if resp != nil && resp.Resp != nil && resp.Resp.Request != nil && resp.Resp.Request.URL != nil {
		source = resp.Resp.Request.URL.String()
	}
	return common.WsdlProbes(requests, source)
}
