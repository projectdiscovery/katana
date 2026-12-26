package headless

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lmittmann/tint"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/engine/headless/auth"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser/blocker"
	"github.com/projectdiscovery/katana/pkg/engine/headless/captcha"
	_ "github.com/projectdiscovery/katana/pkg/engine/headless/captcha/capsolver"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils"
)

type activeCrawler interface {
	Close()
	WaitEvents()
}

type Headless struct {
	logger  *slog.Logger
	options *types.CrawlerOptions

	// pathTrie is the similarity trie of a crawl as one identity. With
	// several identities, each has its own trie in pathTries, so that one
	// identity does not change what is similar for another.
	pathTrie   *utils.PathTrie
	pathTries  map[string]*utils.PathTrie
	pathTrieMu sync.Mutex

	// domainPages is the -mdp budget of the whole crawl: every identity
	// spends from it, so -mdp caps a host once rather than once per identity.
	domainPages *sync.Map

	debugger *CrawlDebugger

	hooks Hooks

	mu             sync.Mutex
	activeCrawlers map[activeCrawler]struct{}
	blockWarned    sync.Map

	// fetchMu keeps recording a fetched row and dropping its held found row
	// one step, against a concurrent flush writing the found row instead.
	fetchMu sync.Mutex
	// foundByScope tracks the held found rows of active crawls per identity so
	// a fetch can drop its held row and Close can flush them on interrupt.
	foundByScope map[string]map[*foundRows]struct{}
}

// New returns a new headless crawler instance
func New(options *types.CrawlerOptions) (*Headless, error) {
	logger := newLogger(options)

	headless := &Headless{
		logger:         logger,
		options:        options,
		activeCrawlers: make(map[activeCrawler]struct{}),
		domainPages:    &sync.Map{},
	}
	if options.Options.FilterSimilar {
		headless.pathTrie = utils.NewPathTrie(options.Options.FilterSimilarThreshold)
	}

	// Show crawl debugger if verbose is enabled
	if options.Options.Verbose {
		headless.debugger = NewCrawlDebugger(8089)
	}

	return headless, nil
}

// writeResult mirrors common.Shared.Output so library users get OnResult
// from headless crawls as they do from standard and hybrid.
func (h *Headless) writeResult(result *output.Result) error {
	// The browser hands us the body whole; the standard engine stops reading
	// at -mrs, so the limit is applied here for the headless engine too.
	common.CapResponseBody(result, h.options.Options.BodyReadSize)

	if err := h.options.OutputWriter.Write(result); err != nil {
		return err
	}
	if h.options.Options.OnResult != nil {
		callOnResult(h.options.Options.OnResult, *result)
	}
	return nil
}

var resultCallbackEntry atomic.Uintptr

//go:noinline
func callOnResult(fn types.OnResultCallback, result output.Result) {
	if resultCallbackEntry.Load() == 0 {
		var pcs [1]uintptr
		if n := runtime.Callers(1, pcs[:]); n > 0 {
			frame, _ := runtime.CallersFrames(pcs[:n]).Next()
			if frame.Entry != 0 {
				resultCallbackEntry.Store(frame.Entry)
			}
		}
	}
	fn(result)
}

func inResultCallback() bool {
	target := resultCallbackEntry.Load()
	if target == 0 {
		return false
	}
	pcs := make([]uintptr, 64)
	for {
		n := runtime.Callers(2, pcs)
		if n < len(pcs) {
			pcs = pcs[:n]
			break
		}
		pcs = make([]uintptr, len(pcs)*2)
	}
	frames := runtime.CallersFrames(pcs)
	for {
		frame, more := frames.Next()
		if frame.Entry == target {
			return true
		}
		if !more {
			return false
		}
	}
}

// dropCustomHeaders removes the -H values Chrome sent from the recorded
// request headers, matching the standard and hybrid engines, which keep
// them only in the raw request.
func dropCustomHeaders(headers, custom map[string]string) {
	for name, value := range custom {
		key := http.CanonicalHeaderKey(name)
		if key == "Cookie" {
			// Chrome merges the -H cookies with the ones the site set,
			// so only the -H cookie names are removed.
			if kept := dropCookies(headers[key], value); kept != "" {
				headers[key] = kept
				continue
			}
		}
		delete(headers, key)
	}
}

func dropCookies(header, custom string) string {
	names := make(map[string]struct{})
	for _, pair := range strings.Split(custom, ";") {
		names[cookieName(pair)] = struct{}{}
	}
	var kept []string
	for _, pair := range strings.Split(header, ";") {
		pair = strings.TrimSpace(pair)
		if _, found := names[cookieName(pair)]; pair != "" && !found {
			kept = append(kept, pair)
		}
	}
	return strings.Join(kept, "; ")
}

func cookieName(pair string) string {
	name, _, _ := strings.Cut(pair, "=")
	return strings.TrimSpace(name)
}

func newLogger(options *types.CrawlerOptions) *slog.Logger {
	if options.Logger != nil {
		return options.Logger
	}

	writer := os.Stderr

	// set global logger with custom options
	level := slog.LevelInfo
	if options.Options.Debug {
		level = slog.LevelDebug
	}
	logger := slog.New(
		tint.NewHandler(writer, &tint.Options{
			Level:      level,
			TimeFormat: time.Kitchen,
		}),
	)
	return logger
}

func validateScopeFunc(h *Headless, URL string) browser.ScopeValidator {
	parsedURL, err := url.Parse(URL)
	if err != nil {
		return func(string) bool { return true }
	}
	rootHostname := parsedURL.Hostname()

	return func(s string) bool {
		// the -exclude policy applies to every URL the browser is asked to
		// visit, not only to the seed target
		if !common.ValidateNetworkPolicy(h.options.NetworkPolicy, s) {
			return false
		}
		if h.options.ScopeManager == nil {
			return true
		}
		parsed, err := url.Parse(s)
		if err != nil {
			return false
		}
		validated, err := h.options.ScopeManager.Validate(parsed, rootHostname)
		if err != nil {
			return false
		}
		return validated
	}
}

// Crawl executes the headless crawling on a given URL
func (h *Headless) Crawl(URL string) error {
	if h.debugger != nil {
		h.debugger.StartURL(URL, 0)
	}
	defer func() {
		if h.debugger != nil {
			h.debugger.EndURL(URL)
		}
	}()

	chromeWSHeaders, err := browser.ParseChromeWSHeaders(h.options.Options.ChromeWSHeaders)
	if err != nil {
		return err
	}

	agents := buildAgents(h.options.Options)
	if len(agents) == 1 {
		return h.crawlAs(URL, agents[0], len(agents), chromeWSHeaders, "")
	}

	diagBaseDir := ""
	if h.options.Options.EnableDiagnostics {
		cwd, _ := os.Getwd()
		diagBaseDir = filepath.Join(cwd, fmt.Sprintf("katana-diagnostics-%s", time.Now().Format(time.RFC3339)))
	}

	// Identities run at the same time, so -ct bounds the whole crawl rather
	// than each identity in turn.
	errs := make([]error, len(agents))
	var wg sync.WaitGroup
	for i, a := range agents {
		wg.Add(1)
		diagDir := agentDiagnosticsDir(diagBaseDir, i, a.label)
		go func() {
			defer wg.Done()
			h.logger.Info("headless agent starting", slog.String("agent", a.label))
			if err := h.crawlAs(URL, a, len(agents), chromeWSHeaders, diagDir); err != nil {
				gologger.Warning().Msgf("headless agent %s failed to crawl %s: %s", a.label, URL, err)
				errs[i] = err
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// pageMaxTimeout is how long one page operation may take. -timeout is the
// crawl's per-request timeout in the other engines; the headless engine passed a
// fixed 30s and never read the option, so -timeout had no effect on a page load.
// A value of zero or less leaves the engine's own default in place.
func pageMaxTimeout(options *types.Options) time.Duration {
	if options == nil || options.Timeout <= 0 {
		return 30 * time.Second
	}
	return time.Duration(options.Timeout) * time.Second
}

// crawlAs crawls URL as identity a, one of agents identities.
func (h *Headless) crawlAs(URL string, a agent, agents int, chromeWSHeaders http.Header, diagnosticsDir string) error {
	dedupScope := a.dedupScope(agents)
	scopeValidator := validateScopeFunc(h, URL)
	customHeaders := h.options.Options.ParseCustomHeaders()
	hostHeaders, err := utils.ParseHostHeaders(h.options.Options.HostHeaders)
	if err != nil {
		return err
	}
	blockedResources, err := blocker.ResourceTypes(h.options.Options.BlockResources)
	if err != nil {
		return err
	}

	found := h.newCrawlFound(dedupScope)
	// Flush after headlessCrawler.Close runs (LIFO), so responses reported
	// while closing pages are handled first and Crawl delivers all rows before
	// returning.
	defer h.releaseCrawlFound(dedupScope, found)
	crawlOpts := crawler.Options{
		Context:                 h.options.Options.Context,
		UseInstalledChrome:      h.options.Options.UseInstalledChrome,
		ChromiumPath:            h.options.Options.SystemChromePath,
		MaxDepth:                h.options.Options.MaxDepth,
		WaitRequest:             newWaitRequest(h.options),
		MaxDomainPages:          h.options.Options.MaxDomainPages,
		DomainPages:             h.domainPages,
		ShowBrowser:             h.options.Options.ShowBrowser,
		MaxCrawlDuration:        h.options.Options.CrawlDuration,
		MaxFailureCount:         h.options.Options.MaxFailureCount,
		NoSandbox:               h.options.Options.HeadlessNoSandbox,
		NoIncognito:             h.options.Options.HeadlessNoIncognito,
		UserDataDir:             h.options.Options.ChromeDataDir,
		Proxy:                   h.options.Options.Proxy,
		MaxBrowsers:             1,
		PageMaxTimeout:          pageMaxTimeout(h.options.Options),
		Retries:                 h.options.Options.Retries,
		ScopeValidator:          scopeValidator,
		AutomaticFormFill:       h.options.Options.AutomaticFormFill,
		CustomHeaders:           customHeaders,
		HostHeaders:             hostHeaders,
		RootURL:                 URL,
		Interactive:             h.options.Options.Interactive,
		InteractionDepth:        h.options.Options.InteractionDepth,
		InteractionSelector:     h.options.Options.InteractionSelector,
		InteractionExclude:      h.options.Options.InteractionExclude,
		InteractionMaxStates:    h.options.Options.InteractionMaxStates,
		InteractionMaxActions:   h.options.Options.InteractionMaxActions,
		InteractionSettle:       h.options.Options.InteractionSettle,
		InteractionDuration:     h.options.Options.InteractionDuration,
		PageLoadStrategy:        h.options.Options.PageLoadStrategy,
		ChromeWSUrl:             h.options.Options.ChromeWSUrl,
		ChromeWSHeaders:         chromeWSHeaders,
		DOMWaitTime:             h.options.Options.DOMWaitTime,
		MaxScrollSteps:          h.options.Options.MaxScrollSteps,
		BlockResources:          blockedResources,
		RewalkSample:            h.options.Options.RewalkSample,
		LinkIdentityBudget:      h.options.Options.LinkIdentityBudget,
		ExplosionBudget:         h.options.Options.ExplosionBudget,
		ExplosionHamming:        h.options.Options.ExplosionHamming,
		URLFingerprint:          h.urlFingerprint(dedupScope),
		AllowDestructiveActions: h.options.Options.AllowDestructiveActions,
		RequestCallback: func(rr *output.Result) {
			if rr == nil || rr.Request == nil {
				return
			}
			if scopeValidator != nil && !scopeValidator(rr.Request.URL) {
				return
			}

			// Register the real (intercepted) request URL before parsing the
			// response body, so that a page linking to itself is not also
			// found as a Request-only entry by performAdditionalAnalysis.
			isUnique := h.registerFetched(dedupScope, rr.Request.URL)

			// Always run additional analysis regardless of uniqueness so we
			// don't miss URL discoveries embedded in a response body that the
			// browser happened to fetch more than once.
			var navigationRequests []*output.Result
			if rr.Response != nil && common.DetectBlock(rr.Response.Resp) != "" {
				h.reportBlock(rr.Response.Resp, rr.Request.URL)
			} else {
				navigationRequests = h.performAdditionalAnalysis(rr, dedupScope, scopeValidator)
			}
			for _, req := range navigationRequests {
				if agents > 1 {
					labelAgent(req, a.label)
				}
			}

			found.add(navigationRequests)

			if !isUnique {
				return
			}

			if rr.Response != nil {
				var req *http.Request
				if rr.Response.Resp != nil {
					req = rr.Response.Resp.Request
				}
				rr.Response.KnowledgeBase = h.options.BuildKnowledgeBase(rr.Response.Body, req, rr.Response.Resp)
				if h.options.Options.OmitRaw {
					rr.Response.Raw = ""
				}
				if h.options.Options.OmitBody {
					rr.Response.Body = ""
				}
			}
			dropCustomHeaders(rr.Request.Headers, customHeaders)
			dropCustomHeaders(rr.Request.Headers, hostHeaders.For(rr.Request.URL))
			// Name the identity so results of several agents can be told apart.
			if agents > 1 {
				labelAgent(rr, a.label)
			}
			if err := h.writeResult(rr); err != nil {
				h.logger.Debug("failed to write result",
					slog.String("error", err.Error()),
				)
			}
		},
		Logger:              h.logger,
		ChromeUser:          h.options.ChromeUser,
		EnableDiagnostics:   h.options.Options.EnableDiagnostics,
		DiagnosticsDir:      diagnosticsDir,
		Trace:               h.options.Options.EnableDiagnostics,
		CookieConsentBypass: true,
		UserArguments:       h.options.Options.ParseHeadlessOptionalArguments(),
		DitClassifier:       h.options.DitClassifier,
		FormDecider:         h.options.FormDecider(),
		Hooks:               h.hooks,
	}

	if a.credentials != "" {
		crawlOpts.AuthUsername, crawlOpts.AuthPassword = splitCredentials(a.credentials)
	}

	if path := h.options.Options.RecordedFlow; path != "" {
		steps, err := auth.StepsFromFile(path, crawlOpts.AuthUsername, crawlOpts.AuthPassword)
		if err != nil {
			return err
		}
		crawlOpts.AuthSteps = steps
	}

	if provider := h.options.Options.CaptchaSolverProvider; provider != "" {
		gologger.Debug().Msgf("captcha solver enabled: provider=%s", provider)
		handler, err := captcha.NewHandler(provider, h.options.Options.CaptchaSolverAPIKey)
		if err != nil {
			gologger.Warning().Msgf("captcha handler init failed: %s", err)
		} else {
			crawlOpts.CaptchaHandler = handler
		}
	}

	// TODO: Make the crawling multi-threaded. Right now concurrency is hardcoded to 1.

	if capturer, ok := h.options.OutputWriter.(interface{ Capture(*output.Result) }); ok {
		crawlOpts.TrafficCallback = capturer.Capture
	}

	headlessCrawler, err := crawler.New(crawlOpts)
	if err != nil {
		return err
	}
	h.mu.Lock()
	if h.activeCrawlers == nil {
		h.activeCrawlers = make(map[activeCrawler]struct{})
	}
	h.activeCrawlers[headlessCrawler] = struct{}{}
	h.mu.Unlock()

	// Close and wait for in-flight page event callbacks before releasing the
	// crawl's held found rows (LIFO), so responses reported while closing pages
	// are handled first and Crawl delivers all rows before returning.
	defer func() {
		headlessCrawler.Close()
		headlessCrawler.WaitEvents()
		h.mu.Lock()
		delete(h.activeCrawlers, headlessCrawler)
		h.mu.Unlock()
	}()

	if err = headlessCrawler.Crawl(URL); err != nil {
		return err
	}
	return nil
}

func (h *Headless) Close() error {
	h.mu.Lock()
	crawlers := make([]activeCrawler, 0, len(h.activeCrawlers))
	for c := range h.activeCrawlers {
		crawlers = append(crawlers, c)
	}
	h.mu.Unlock()

	for _, c := range crawlers {
		c.Close()
	}

	if h.debugger != nil {
		h.debugger.Close()
	}

	// When Close is called from OnResult or a browser event callback, skip
	// waiting on callbacks and flushing held rows here: waiting would deadlock
	// on the calling callback, and flushing would re-enter OnResult while the
	// caller holds a lock or sync.Once. Crawl unwinds after Close and flushes
	// held rows in releaseCrawlFound once the callback returns.
	if browser.InCallback() || inResultCallback() {
		return nil
	}

	for _, c := range crawlers {
		c.WaitEvents()
	}

	h.flushFound()
	return nil
}

// newCrawlFound registers a crawl's held found rows under dedupScope.
func (h *Headless) newCrawlFound(dedupScope string) *foundRows {
	found := newFoundRowsForKey(
		func(rows []*output.Result) { h.writeUnfetched(dedupScope, rows) },
		func(row *output.Result) string {
			if row == nil || row.Request == nil {
				return ""
			}
			return h.foundURLKey(dedupScope, row.Request.URL, row.Request.OutOfScope)
		},
	)

	h.mu.Lock()
	if h.foundByScope == nil {
		h.foundByScope = make(map[string]map[*foundRows]struct{})
	}
	if h.foundByScope[dedupScope] == nil {
		h.foundByScope[dedupScope] = make(map[*foundRows]struct{})
	}
	h.foundByScope[dedupScope][found] = struct{}{}
	h.mu.Unlock()

	return found
}

// releaseCrawlFound flushes a completed crawl's held found rows and removes it
// from the active set so finished seeds do not retain rows in memory.
func (h *Headless) releaseCrawlFound(dedupScope string, found *foundRows) {
	found.flush()

	h.mu.Lock()
	if set := h.foundByScope[dedupScope]; set != nil {
		delete(set, found)
		if len(set) == 0 {
			delete(h.foundByScope, dedupScope)
		}
	}
	h.mu.Unlock()
}

// removeFound drops key from every active crawl's held found rows in dedupScope.
func (h *Headless) removeFound(dedupScope, key string) {
	h.mu.Lock()
	set := h.foundByScope[dedupScope]
	held := make([]*foundRows, 0, len(set))
	for rows := range set {
		held = append(held, rows)
	}
	h.mu.Unlock()

	for _, rows := range held {
		rows.remove(key)
	}
}

// flushFound writes the held found rows of every active crawl once all crawlers
// have closed.
func (h *Headless) flushFound() {
	h.mu.Lock()
	var found []*foundRows
	for _, set := range h.foundByScope {
		for rows := range set {
			found = append(found, rows)
		}
	}
	h.mu.Unlock()

	for _, rows := range found {
		rows.flush()
	}
}

// writeUnfetched writes the results in found whose URL the browser did not
// fetch. A fetched URL already has a row that carries its response.
func (h *Headless) writeUnfetched(dedupScope string, found []*output.Result) {
	toWrite := make([]*output.Result, 0, len(found))

	h.fetchMu.Lock()
	for _, result := range found {
		if result == nil || result.Request == nil {
			continue
		}
		key := h.foundURLKey(dedupScope, result.Request.URL, result.Request.OutOfScope)
		if h.options.UniqueFilter.HasURL(key) ||
			h.options.UniqueFilter.HasURL(h.writtenFoundKey(key)) {
			continue
		}
		h.options.UniqueFilter.UniqueURL(h.writtenFoundKey(key))
		toWrite = append(toWrite, result)
	}
	h.fetchMu.Unlock()

	for _, result := range toWrite {
		err := h.writeResult(result)
		if err != nil {
			h.logger.Debug("failed to write navigation result",
				slog.String("url", result.Request.URL),
				slog.String("error", err.Error()),
			)
		}
	}
}

func (h *Headless) reportBlock(resp *http.Response, requested string) {
	protection := common.DetectBlock(resp)
	if protection == "" {
		return
	}
	host := common.RespondingHost(resp, requested)
	if common.ReportBlock(&h.blockWarned, host, protection, true) {
		common.NotifyBlocked(h.options.Options, host, protection, common.BlockedURL(resp, requested))
	}
}

// urlFingerprint is the -fsu link filter for dedupScope, nil when -fsu is off.
func (h *Headless) urlFingerprint(dedupScope string) func(string) string {
	if !h.options.Options.FilterSimilar {
		return nil
	}
	trie := h.trieFor(dedupScope)
	return func(rawURL string) string { return utils.FingerprintURL(rawURL, trie) }
}

func agentDiagnosticsDir(baseDir string, index int, label string) string {
	if baseDir == "" {
		return ""
	}
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '_'
		}
	}, label)
	if safe == "" {
		safe = "agent"
	}
	return filepath.Join(baseDir, fmt.Sprintf("%d-%s", index+1, safe))
}

// isUniqueURL reports whether rawURL is new within dedupScope, the prefix that
// keeps the results of each crawl identity apart.
func (h *Headless) isUniqueURL(dedupScope, rawURL string) bool {
	return h.options.UniqueFilter.UniqueURL(h.dedupKey(dedupScope, rawURL))
}

// registerFetched records that the browser fetched rawURL and reports whether
// it gets a fetched row within dedupScope. The record is exact: a repeated
// fetch of the same URL is not reported new when the similarity key changes as
// the trie learns. A fetch deduplicated by the similarity key writes no row,
// so it does not record the exact key and a held found row for it remains.
func (h *Headless) registerFetched(dedupScope, rawURL string) bool {
	h.fetchMu.Lock()
	defer h.fetchMu.Unlock()

	key := h.fetchedKey(dedupScope, rawURL)
	if h.options.UniqueFilter.HasURL(key) ||
		h.options.UniqueFilter.HasURL(h.writtenFoundKey(key)) {
		return false
	}
	if !h.isUniqueURL(dedupScope, rawURL) {
		return false
	}
	h.options.UniqueFilter.UniqueURL(key)
	h.removeFound(dedupScope, key)

	return true
}

// writtenFoundKey is the key under which a written found row is recorded so a
// fetch arriving after the flush does not write a second row.
func (h *Headless) writtenFoundKey(fetchedKey string) string {
	return "written\x00" + fetchedKey
}

// fetchedKey is the key under which registerFetched records rawURL.
func (h *Headless) fetchedKey(dedupScope, rawURL string) string {
	if h.options.Options.IgnoreQueryParams {
		rawURL = utils.ReplaceAllQueryParam(rawURL, "")
	}

	return "fetched\x00" + dedupScope + rawURL
}

// foundURLKey is the key a held found row is tracked and written under. An
// out-of-scope row uses its own namespace so another seed's in-scope or fetched
// row for the same URL is not suppressed.
func (h *Headless) foundURLKey(dedupScope, rawURL string, outOfScope bool) string {
	key := h.fetchedKey(dedupScope, rawURL)
	if outOfScope {
		return "oos\x00" + key
	}

	return key
}

// dedupKey is the key rawURL is deduplicated by within dedupScope.
func (h *Headless) dedupKey(dedupScope, rawURL string) string {
	dedupKey := rawURL
	if h.options.Options.IgnoreQueryParams {
		dedupKey = utils.ReplaceAllQueryParam(dedupKey, "")
	}
	if h.options.Options.FilterSimilar {
		dedupKey = utils.FingerprintURL(dedupKey, h.trieFor(dedupScope))
	}

	return dedupScope + dedupKey
}

// trieFor returns the similarity trie of dedupScope. The empty scope, a crawl
// as one identity, uses h.pathTrie as before.
func (h *Headless) trieFor(dedupScope string) *utils.PathTrie {
	if dedupScope == "" || h.pathTrie == nil {
		return h.pathTrie
	}
	h.pathTrieMu.Lock()
	defer h.pathTrieMu.Unlock()
	trie, ok := h.pathTries[dedupScope]
	if !ok {
		if h.pathTries == nil {
			h.pathTries = map[string]*utils.PathTrie{}
		}
		trie = utils.NewPathTrie(h.options.Options.FilterSimilarThreshold)
		h.pathTries[dedupScope] = trie
	}
	return trie
}

// labelAgent names identity label on result: in request.agent for every
// result, and also in response.extra.agent when the result has a response.
func labelAgent(rr *output.Result, label string) {
	if rr == nil {
		return
	}
	if rr.Request != nil {
		rr.Request.Agent = label
	}
	if rr.Response != nil {
		if rr.Response.Extra == nil {
			rr.Response.Extra = map[string]any{}
		}
		rr.Response.Extra["agent"] = label
	}
}

func (h *Headless) performAdditionalAnalysis(rr *output.Result, dedupScope string, scopeValidator ...browser.ScopeValidator) []*output.Result {
	var inScope browser.ScopeValidator
	if len(scopeValidator) > 0 {
		inScope = scopeValidator[0]
	}
	displayOutScope := h.options != nil && h.options.Options != nil && h.options.Options.DisplayOutScope
	newNavigations := h.options.Parser.ParseResponse(rr.Response)

	navigationRequests := make([]*output.Result, 0)
	for _, resp := range newNavigations {
		if h.options != nil && !common.ValidateNetworkPolicy(h.options.NetworkPolicy, resp.URL) {
			continue
		}
		if !displayOutScope && inScope != nil && !inScope(resp.URL) {
			continue
		}
		// Skip a URL the browser fetched, or one similar to a fetched URL: the
		// fetch has its own row. This only keeps fetched URLs out of the held
		// rows; writeUnfetched checks again, as a URL can be fetched after it is
		// found. Report each other found URL once, under a key kept apart from
		// the fetched one so that finding a URL does not drop the row of its
		// later fetch.
		key := h.dedupKey(dedupScope, resp.URL)
		if displayOutScope && inScope != nil && !inScope(resp.URL) {
			// An out-of-scope URL kept under -display-out-scope may still be in
			// scope for another seed, so it uses its own key and does not consume
			// the found, fetched, or written keys of that URL.
			if !h.options.UniqueFilter.UniqueURL("oos\x00" + key) {
				continue
			}
			resp.OutOfScope = true
			navigationRequests = append(navigationRequests, &output.Result{
				Request: resp,
			})
			continue
		}
		if h.options.UniqueFilter.HasURL(h.fetchedKey(dedupScope, resp.URL)) ||
			h.options.UniqueFilter.HasURL(key) ||
			!h.options.UniqueFilter.UniqueURL("found\x00"+key) {
			continue
		}
		navigationRequests = append(navigationRequests, &output.Result{
			Request: resp,
		})
	}
	return navigationRequests
}

// newWaitRequest returns the gate the headless crawl applies before each page
// navigation: the -rl, -rlm and -hrl rate limits and the -rd delay. The
// standard and hybrid engines apply them before every request; the browser
// engine applied none of them, so a headless crawl ignored the limits the user
// set. It returns nil when no limit is configured, so the crawl keeps its
// current path in that case.
func newWaitRequest(options *types.CrawlerOptions) func(context.Context, string) error {
	if options == nil || options.Options == nil {
		return nil
	}
	if options.RateLimit == nil && options.RateLimitMinute == nil && options.HostRateLimit == nil && options.Options.Delay == 0 {
		return nil
	}
	return func(ctx context.Context, host string) error {
		// every take is context-aware: a crawl that ends while it waits for a
		// token returns without taking one, so the token is not lost to a crawl
		// that has already stopped
		if options.RateLimit != nil {
			if err := options.RateLimit.TakeContext(ctx); err != nil {
				return err
			}
		}
		if options.RateLimitMinute != nil {
			if err := options.RateLimitMinute.TakeContext(ctx); err != nil {
				return err
			}
		}
		if options.HostRateLimit != nil {
			// the auto limiter creates a host's bucket on its first take and
			// hands a concurrent first take the bucket already stored
			if err := options.HostRateLimit.TakeContext(ctx, strings.ToLower(host)); err != nil {
				return err
			}
		}
		if options.Options.Delay > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(options.Options.Delay) * time.Second):
			}
		}
		return nil
	}
}
