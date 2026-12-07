package headless

import (
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lmittmann/tint"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/engine/headless/auth"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/captcha"
	_ "github.com/projectdiscovery/katana/pkg/engine/headless/captcha/capsolver"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils"
)

type Headless struct {
	logger  *slog.Logger
	options *types.CrawlerOptions

	pathTrie *utils.PathTrie

	debugger *CrawlDebugger

	hooks Hooks

	mu             sync.Mutex
	activeCrawlers map[*crawler.Crawler]struct{}
	blockWarned    sync.Map
}

// New returns a new headless crawler instance
func New(options *types.CrawlerOptions) (*Headless, error) {
	logger := newLogger(options)

	headless := &Headless{
		logger:         logger,
		options:        options,
		activeCrawlers: make(map[*crawler.Crawler]struct{}),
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
	if err := h.options.OutputWriter.Write(result); err != nil {
		return err
	}
	if h.options.Options.OnResult != nil {
		h.options.Options.OnResult(*result)
	}
	return nil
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

	scopeValidator := validateScopeFunc(h, URL)
	customHeaders := h.options.Options.ParseCustomHeaders()
	crawlOpts := crawler.Options{
		Context:                 h.options.Options.Context,
		UseInstalledChrome:      h.options.Options.UseInstalledChrome,
		ChromiumPath:            h.options.Options.SystemChromePath,
		MaxDepth:                h.options.Options.MaxDepth,
		ShowBrowser:             h.options.Options.ShowBrowser,
		MaxCrawlDuration:        h.options.Options.CrawlDuration,
		MaxFailureCount:         h.options.Options.MaxFailureCount,
		NoSandbox:               h.options.Options.HeadlessNoSandbox,
		NoIncognito:             h.options.Options.HeadlessNoIncognito,
		UserDataDir:             h.options.Options.ChromeDataDir,
		Proxy:                   h.options.Options.Proxy,
		MaxBrowsers:             1,
		PageMaxTimeout:          30 * time.Second,
		ScopeValidator:          scopeValidator,
		AutomaticFormFill:       h.options.Options.AutomaticFormFill,
		CustomHeaders:           customHeaders,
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
		RewalkSample:            h.options.Options.RewalkSample,
		LinkIdentityBudget:      h.options.Options.LinkIdentityBudget,
		URLFingerprint:          h.urlFingerprint(),
		AllowDestructiveActions: h.options.Options.AllowDestructiveActions,
		RequestCallback: func(rr *output.Result) {
			if rr == nil || rr.Request == nil {
				return
			}
			if scopeValidator != nil && !scopeValidator(rr.Request.URL) {
				return
			}

			// Register the real (intercepted) request URL before parsing the
			// response body for additional discoveries. This ensures that real
			// results with full response data always take priority over
			// synthetic Request-only entries produced by performAdditionalAnalysis.
			isUnique := h.isUniqueURL(rr.Request.URL)

			// Always run additional analysis regardless of uniqueness so we
			// don't miss URL discoveries embedded in a response body that the
			// browser happened to fetch more than once.
			var navigationRequests []*output.Result
			if rr.Response != nil && common.DetectBlock(rr.Response.Resp) != "" {
				h.reportBlock(rr.Response.Resp, rr.Request.URL)
			} else {
				navigationRequests = h.performAdditionalAnalysis(rr)
			}
			for _, req := range navigationRequests {
				if err := h.writeResult(req); err != nil {
					h.logger.Debug("failed to write navigation result",
						slog.String("url", func() string {
							if req != nil && req.Request != nil {
								return req.Request.URL
							}
							return ""
						}()),
						slog.String("error", err.Error()),
					)
				}
			}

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
			if err := h.writeResult(rr); err != nil {
				h.logger.Debug("failed to write result",
					slog.String("error", err.Error()),
				)
			}
		},
		Logger:              h.logger,
		ChromeUser:          h.options.ChromeUser,
		EnableDiagnostics:   h.options.Options.EnableDiagnostics,
		Trace:               h.options.Options.EnableDiagnostics,
		CookieConsentBypass: true,
		UserArguments:       h.options.Options.ParseHeadlessOptionalArguments(),
		DitClassifier:       h.options.DitClassifier,
		FormDecider:         h.options.FormDecider(),
		Hooks:               h.hooks,
	}

	if creds := h.options.Options.AuthCredentials; creds != "" {
		parts := strings.SplitN(creds, ":", 2)
		crawlOpts.AuthUsername = parts[0]
		if len(parts) > 1 {
			crawlOpts.AuthPassword = parts[1]
		}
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
		h.activeCrawlers = make(map[*crawler.Crawler]struct{})
	}
	h.activeCrawlers[headlessCrawler] = struct{}{}
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		delete(h.activeCrawlers, headlessCrawler)
		h.mu.Unlock()
		headlessCrawler.Close()
	}()

	if err = headlessCrawler.Crawl(URL); err != nil {
		return err
	}
	return nil
}

func (h *Headless) Close() error {
	h.mu.Lock()
	crawlers := make([]*crawler.Crawler, 0, len(h.activeCrawlers))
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
	return nil
}

func (h *Headless) reportBlock(resp *http.Response, requested string) {
	protection := common.DetectBlock(resp)
	if protection == "" {
		return
	}
	common.ReportBlock(&h.blockWarned, common.RespondingHost(resp, requested), protection, true)
}

// urlFingerprint is the -fsu link filter for the crawler, nil when -fsu is off.
func (h *Headless) urlFingerprint() func(string) string {
	if !h.options.Options.FilterSimilar {
		return nil
	}
	return func(rawURL string) string { return utils.FingerprintURL(rawURL, h.pathTrie) }
}

func (h *Headless) isUniqueURL(rawURL string) bool {
	dedupKey := rawURL
	if h.options.Options.IgnoreQueryParams {
		dedupKey = utils.ReplaceAllQueryParam(dedupKey, "")
	}
	if h.options.Options.FilterSimilar {
		dedupKey = utils.FingerprintURL(dedupKey, h.pathTrie)
	}
	return h.options.UniqueFilter.UniqueURL(dedupKey)
}

func (h *Headless) performAdditionalAnalysis(rr *output.Result) []*output.Result {
	newNavigations := h.options.Parser.ParseResponse(rr.Response)

	navigationRequests := make([]*output.Result, 0)
	for _, resp := range newNavigations {
		if !h.isUniqueURL(resp.URL) {
			continue
		}
		navigationRequests = append(navigationRequests, &output.Result{
			Request: resp,
		})
	}
	return navigationRequests
}
