package crawler

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/adrianbrad/queue"
	"github.com/happyhackingspace/dit"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/decider"
	"github.com/projectdiscovery/katana/pkg/engine/headless/auth"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/captcha"
	"github.com/projectdiscovery/katana/pkg/engine/headless/cartography"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler/diagnostics"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler/normalizer"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler/normalizer/simhash"
	"github.com/projectdiscovery/katana/pkg/engine/headless/graph"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/katana/pkg/output"
	katanautils "github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/projectdiscovery/rod/lib/utils"
)

type Crawler struct {
	logger          *slog.Logger
	launcher        *browser.Launcher
	options         Options
	crawlQueue      queue.Queue[*types.Action]
	crawlGraph      *graph.CrawlGraph
	rewalkResults   []RewalkResult
	simhashOracle   *simhash.Oracle
	uniqueActions   map[string]struct{}
	similarLinks    map[string]struct{}
	linkIdentities  map[string]int
	linkPositions   map[string]*linkPosition
	explosionBudget *cartography.ExplosionBudget
	// explosionRejected holds the states that the explosion budget rejected.
	explosionRejected map[string]struct{}
	diagnostics       diagnostics.Writer
	// loginMu guards loggedIn, loginHost and loginRejected, which every crawl
	// worker reads and a sign-in writes.
	loginMu  sync.Mutex
	loggedIn bool
	// loginHost is the origin (scheme, host and port) that established the
	// session. Relogin stays on that origin, so an in-scope form on another
	// subdomain, port or plain-HTTP URL never gets the credentials.
	loginHost string
	// loginRejected stops auto-login after the app rejected the credentials,
	// so a wrong password is not sent again on every later login page.
	loginRejected bool
	// loginConfirmed records that a reloaded target came back without the
	// login form, so a later redirect to it is a restricted page, not a
	// rejected login.
	loginConfirmed bool
	closeOnce      sync.Once
	// domainPages counts the pages each host has spent from the -mdp budget.
	domainPages sync.Map
	spaRoutes   spaRoutes
}

type Options struct {
	Context            context.Context
	UseInstalledChrome bool
	ChromiumPath       string
	MaxBrowsers        int
	MaxDepth           int
	PageMaxTimeout     time.Duration
	// Retries is how many times a page load that fails at the transport level is
	// tried again, from -retry. Zero retries the load once, as before.
	Retries             int
	NoSandbox           bool
	NoIncognito         bool
	ShowBrowser         bool
	SlowMotion          bool
	MaxCrawlDuration    time.Duration
	MaxFailureCount     int
	Trace               bool
	CookieConsentBypass bool
	AutomaticFormFill   bool
	PageLoadStrategy    string
	ChromeWSUrl         string
	ChromeWSHeaders     http.Header
	DOMWaitTime         int
	MaxScrollSteps      int
	BlockResources      []proto.NetworkResourceType
	UserDataDir         string

	// AllowDestructiveActions lets the crawler click controls and submit forms
	// that look irreversible (delete, pay, log out). They are skipped by default.
	AllowDestructiveActions bool

	// EnableDiagnostics enables the diagnostics mode
	// which writes diagnostic information to a directory
	// specified by the DiagnosticsDir optionally.
	EnableDiagnostics bool
	DiagnosticsDir    string

	Proxy                 string
	Logger                *slog.Logger
	ScopeValidator        browser.ScopeValidator
	RequestCallback       func(*output.Result)
	TrafficCallback       func(*output.Result)
	CustomHeaders         map[string]string
	HostHeaders           katanautils.HostHeaders
	RootURL               string
	Interactive           bool
	InteractionDepth      int
	InteractionSelector   string
	InteractionExclude    string
	InteractionMaxStates  int
	InteractionMaxActions int
	InteractionSettle     time.Duration
	InteractionDuration   time.Duration
	ChromeUser            *user.User
	CaptchaHandler        *captcha.Handler
	UserArguments         map[string]string

	AuthUsername  string
	AuthPassword  string
	DitClassifier *dit.Classifier
	// FormDecider classifies form fields the rules cannot, nil disables it
	FormDecider decider.Decider
	// AuthSteps, when non-empty, are replayed once against the browser context
	// before the crawl queue starts (recorded / multi-step login).
	AuthSteps []auth.LoginStep
	// URLFingerprint maps a link target to its similar-URL key (-fsu), so
	// links sharing a key are followed once. Nil follows every link.
	URLFingerprint func(rawURL string) string
	// WaitRequest, when set, applies the crawl request limits (-rl, -rlm,
	// -hrl and -rd) before an action that sends a request to the site: a page
	// load, a link click, or a form submission.
	WaitRequest func(ctx context.Context, host string) error

	// RewalkSample is how many discovered paths to clean-session rewalk after the crawl (0 = off).
	RewalkSample int
	// MaxDomainPages caps how many pages of one host the crawl navigates to
	// (-mdp). The seed takes the first slot. Zero is unlimited.
	MaxDomainPages int
	// DomainPages is the -mdp budget shared by every crawler of one crawl, one
	// per identity, so the cap holds for the whole crawl. Nil gives this
	// crawler its own budget.
	DomainPages *sync.Map

	// LinkIdentityBudget is how many near-duplicate doors (same
	// cartography.LinkKey) to enqueue. Zero or less disables the check.
	LinkIdentityBudget int

	// ExplosionBudget is how many near-duplicate pages to fully explore. Zero
	// or less disables the check.
	ExplosionBudget int
	// ExplosionHamming is the max simhash distance for explosion clustering
	// (0 or less = cartography.DefaultMaxHamming).
	ExplosionHamming int

	// Hooks installs optional lifecycle callbacks. See Hooks for semantics.
	// The zero value disables all callbacks.
	Hooks Hooks
}

var domNormalizer *normalizer.Normalizer
var initOnce sync.Once
var initError error

func init() {
	initOnce.Do(func() {
		var err error
		domNormalizer, err = normalizer.New()
		if err != nil {
			initError = errors.Wrap(err, "failed to create domnormalizer")
		}
	})
}

func New(opts Options) (*Crawler, error) {
	if initError != nil {
		return nil, initError
	}

	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}

	var crawler *Crawler
	requestCallback := func(result *output.Result) {
		if crawler != nil {
			crawler.spaRoutes.collect(result, opts.ScopeValidator)
		}
		if opts.RequestCallback != nil {
			opts.RequestCallback(result)
		}
	}
	launcher, err := browser.NewLauncher(browser.LauncherOptions{
		UseInstalledChrome:  opts.UseInstalledChrome,
		ChromiumPath:        opts.ChromiumPath,
		MaxBrowsers:         opts.MaxBrowsers,
		PageMaxTimeout:      opts.PageMaxTimeout,
		ShowBrowser:         opts.ShowBrowser,
		RequestCallback:     requestCallback,
		Interactive:         opts.Interactive,
		TrafficCallback:     opts.TrafficCallback,
		SlowMotion:          opts.SlowMotion,
		ScopeValidator:      opts.ScopeValidator,
		ChromeUser:          opts.ChromeUser,
		Trace:               opts.Trace,
		CookieConsentBypass: opts.CookieConsentBypass,
		BlockResources:      opts.BlockResources,
		NoSandbox:           opts.NoSandbox,
		NoIncognito:         opts.NoIncognito,
		PageLoadStrategy:    opts.PageLoadStrategy,
		ChromeWSUrl:         opts.ChromeWSUrl,
		ChromeWSHeaders:     opts.ChromeWSHeaders,
		DOMWaitTime:         opts.DOMWaitTime,
		UserDataDir:         opts.UserDataDir,
		Proxy:               opts.Proxy,
		UserArguments:       opts.UserArguments,
		CustomHeaders:       opts.CustomHeaders,
		HostHeaders:         opts.HostHeaders,
		CookieURL:           opts.RootURL,
	})
	if err != nil {
		return nil, err
	}

	var diagnosticsWriter diagnostics.Writer
	if opts.EnableDiagnostics {
		directory := opts.DiagnosticsDir
		if directory == "" {
			cwd, _ := os.Getwd()
			directory = filepath.Join(cwd, fmt.Sprintf("katana-diagnostics-%s", time.Now().Format(time.RFC3339)))
		}

		writer, err := diagnostics.NewWriter(directory)
		if err != nil {
			return nil, err
		}
		diagnosticsWriter = writer
		opts.DiagnosticsDir = directory
		opts.Logger.Info("Diagnostics enabled", slog.String("directory", directory))
	}

	crawler = &Crawler{
		launcher:      launcher,
		options:       opts,
		logger:        opts.Logger,
		uniqueActions: make(map[string]struct{}),
		similarLinks:  make(map[string]struct{}),
		diagnostics:   diagnosticsWriter,
		simhashOracle: simhash.NewOracle(),
	}
	if opts.ExplosionBudget > 0 {
		crawler.explosionBudget = cartography.NewExplosionBudget(opts.ExplosionBudget, opts.ExplosionHamming)
	}
	return crawler, nil
}

func (c *Crawler) Close() {
	c.closeOnce.Do(func() {
		c.launcher.Close()
		if c.diagnostics != nil {
			if err := c.diagnostics.Close(); err != nil {
				c.logger.Warn("Failed to close diagnostics", slog.String("error", err.Error()))
			}
		}
	})
}

// WaitEvents waits for page event callbacks started by this crawler to finish.
// Call it after Close from outside any callback so callbacks calling Close do
// not deadlock waiting on themselves.
func (c *Crawler) WaitEvents() {
	c.launcher.WaitEvents()
}

func (c *Crawler) GetCrawlGraph() *graph.CrawlGraph {
	return c.crawlGraph
}

// Paths returns replayable paths from the entrypoint to every discovered location.
func (c *Crawler) Paths() ([]*types.Path, error) {
	if c == nil || c.crawlGraph == nil {
		return nil, nil
	}
	paths, unreachable, err := c.crawlGraph.PathsFrom(emptyPageHash)
	if err != nil {
		return nil, err
	}
	if len(unreachable) > 0 && c.logger != nil {
		c.logger.Warn("Crawl states have no path from the entrypoint",
			slog.Int("count", len(unreachable)),
			slog.Any("states", unreachable),
		)
	}
	return paths, nil
}

func (c *Crawler) writePathsExport() error {
	if c.crawlGraph == nil || c.options.DiagnosticsDir == "" {
		return nil
	}
	paths, err := c.Paths()
	if err != nil {
		return err
	}
	if paths == nil {
		paths = []*types.Path{}
	}
	data, err := json.MarshalIndent(paths, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(c.options.DiagnosticsDir, "paths.json"), data, 0644)
}

func (c *Crawler) Crawl(URL string) error {
	defer func() {
		if c.diagnostics == nil {
			return
		}
		err := c.crawlGraph.DrawGraph(filepath.Join(c.options.DiagnosticsDir, "crawl-graph.dot"))
		if err != nil {
			c.logger.Error("Failed to draw crawl graph", slog.String("error", err.Error()))
		}
		if err := c.writePathsExport(); err != nil {
			c.logger.Error("Failed to write paths export", slog.String("error", err.Error()))
		}
		if err := c.writeRewalkExport(); err != nil {
			c.logger.Error("Failed to write rewalk export", slog.String("error", err.Error()))
		}
	}()

	actions := []*types.Action{{
		Type:     types.ActionTypeLoadURL,
		Input:    URL,
		Depth:    0,
		OriginID: emptyPageHash,
	}}

	crawlQueue := queue.NewLinked(actions)
	c.crawlQueue = crawlQueue

	// The seed counts as a followed URL, so a similar link to it is skipped.
	c.markSimilarURL(URL)

	crawlGraph := graph.NewCrawlGraph()
	c.crawlGraph = crawlGraph

	// Add the initial blank state
	err := crawlGraph.AddPageState(types.PageState{
		UniqueID: emptyPageHash,
		URL:      "about:blank",
		Depth:    0,
	})
	if err != nil {
		return err
	}

	parentCtx := c.options.Context
	if parentCtx == nil {
		parentCtx = context.Background()
	}

	// Authentication is setup, not crawling: MaxCrawlDuration starts only after
	// a session is established so a slow SSO flow cannot consume the crawl's
	// entire time budget. The caller's context still bounds both phases.
	if len(c.options.AuthSteps) > 0 {
		if err := c.runRecordedAuthFlow(parentCtx); err != nil {
			return err
		}
	}

	// Create a master context that will automatically cancel all page operations
	// once the per-URL crawl deadline is reached.
	var (
		ctx           context.Context
		cancel        context.CancelFunc
		localDeadline bool
	)
	if c.options.MaxCrawlDuration > 0 {
		ctx, cancel = context.WithTimeout(parentCtx, c.options.MaxCrawlDuration)
		localDeadline = true
	} else {
		ctx, cancel = context.WithCancel(parentCtx)
	}
	defer cancel()
	// Rewalk on parentCtx so -ct stopping the crawl does not skip rewalk,
	// while Ctrl+C / caller cancellation still stops it and rewalkTimeout bounds it.
	defer c.maybeRewalk(parentCtx)
	if c.options.Interactive {
		uiCtx := ctx
		if c.options.InteractionDuration > 0 {
			var stop context.CancelFunc
			uiCtx, stop = context.WithTimeout(ctx, c.options.InteractionDuration)
			defer stop()
		}
		if err := c.crawlInteractive(uiCtx, URL); err != nil {
			if ctx.Err() != nil {
				if localDeadline && parentCtx.Err() == nil {
					return nil
				}
				return ctx.Err()
			}
			if errors.Is(err, context.DeadlineExceeded) {
				c.logger.Info("UI exploration time limit reached; continuing queued crawl")
			} else {
				c.logger.Warn("interactive exploration stopped early; continuing queued crawl", slog.String("error", err.Error()))
			}
		}
	}

	consecutiveFailures := 0

	for {
		select {
		case <-ctx.Done():
			// Distinguish internal max-duration from external parent cancellation
			if localDeadline && parentCtx.Err() == nil {
				c.logger.Debug("Max crawl duration reached, stopping crawl")
				return nil
			}
			c.logger.Debug("Context cancelled, stopping headless crawl")
			return ctx.Err()
		default:
			// Check for too many failures
			if c.options.MaxFailureCount > 0 && consecutiveFailures >= c.options.MaxFailureCount {
				c.logger.Warn("Too many consecutive failures, stopping crawl",
					slog.Int("failures", consecutiveFailures),
					slog.Int("max_allowed", c.options.MaxFailureCount),
					slog.Int("remaining_actions", c.crawlQueue.Size()),
				)
				return nil
			}

			action, err := crawlQueue.Get()
			if err == queue.ErrNoElementsAvailable {
				c.logger.Debug("No more actions to process")
				return nil
			}
			if err != nil {
				return err
			}

			if c.options.MaxDepth > 0 && action.Depth > c.options.MaxDepth {
				continue
			}

			// -mdp is spent on the actions the crawl queue navigates to, and
			// only there: shortest-path navigation and -rewalk-sample replay
			// their steps through executeCrawlStateAction, and charging a
			// replay would spend a page the crawl already visited and leave
			// the replay on the wrong page.
			if !c.allowsNavigation(action) {
				c.logger.Debug("Skipping navigation past the per-domain page limit",
					slog.String("action", action.String()),
					slog.Int("max_domain_pages", c.options.MaxDomainPages),
				)
				continue
			}

			page, err := c.launcher.GetPageFromPool()
			if err != nil {
				return err
			}

			originalPage := page.CurrentPage()
			page.SetPage(originalPage.Context(ctx))

			c.logger.Debug("Processing action",
				slog.String("action", action.String()),
			)

			if err := c.crawlFn(ctx, action, page, originalPage); err != nil {
				if err == ErrNoCrawlingAction {
					return nil
				}
				if errors.Is(err, ErrElementNotVisible) {
					consecutiveFailures++
					continue
				}
				var npe *rod.NoPointerEventsError
				var ish *rod.InvisibleShapeError
				if errors.As(err, &npe) || errors.As(err, &ish) {
					c.logger.Debug("Skipping action as it is not visible",
						slog.String("action", action.String()),
						slog.String("error", err.Error()),
					)
					consecutiveFailures++
					continue
				}
				var ne *rod.NavigationError
				if errors.As(err, &ne) {
					c.logger.Debug("Skipping action as navigation failed",
						slog.String("action", action.String()),
						slog.String("error", err.Error()),
					)
					consecutiveFailures++
					continue
				}
				if errors.Is(err, ErrNoNavigationPossible) {
					c.logger.Debug("Skipping action as no navigation possible", slog.String("action", action.String()))
					consecutiveFailures++
					continue
				}
				var msce *utils.MaxSleepCountError
				if errors.As(err, &msce) {
					c.logger.Debug("Skipping action as it is taking too long", slog.String("action", action.String()))
					consecutiveFailures++
					continue
				}

				c.logger.Debug("Skipping action due to site-specific error",
					slog.String("error", err.Error()),
					slog.String("action", action.String()),
				)
				consecutiveFailures++
				continue
			}

			consecutiveFailures = 0
		}
	}
}

// walkDestination captures the state the page landed on after an eager form
// submit, discovers its navigations and keeps the graph edge, so the page the
// last submit landed on is explored even when the action queue is empty. Its
// links are queued and its forms go through the queued fill path, whose
// navigateBackToStateOrigin restores the destination before they submit.
func (c *Crawler) walkDestination(ctx context.Context, page *browser.BrowserPage, origin *types.PageState, cause *types.Action) error {
	// pending routes of a destination that is not discovered are dropped by
	// the deferred discard, like crawlFn's own early exits.
	drainedRoutes := false
	defer func() {
		if !drainedRoutes {
			c.spaRoutes.discard()
		}
	}()
	// the same pre-discovery steps crawlFn runs on a page it reached, in the
	// same order: an eager submit can land on a page with a captcha, a login
	// form, or links that only appear after scrolling, and discovering it
	// without the step would read the widget, miss auto-login, or lose links.
	if c.options.CaptchaHandler != nil {
		if html, htmlErr := page.HTML(); htmlErr == nil {
			handled, solveErr := c.options.CaptchaHandler.HandleIfCaptcha(ctx, page.Page, html)
			if solveErr != nil {
				gologger.Warning().Msgf("captcha solving failed: %s", solveErr)
			}
			if handled && solveErr == nil {
				_ = page.WaitPageLoadHeurisitics()
			}
			if handled {
				// Skip navigation discovery on captcha pages — the discovered
				// links/forms belong to the captcha widget, not the real page.
				return nil
			}
		}
	}
	// the walk stays on the page the submit landed on: the cause's target is
	// not loaded again after sign-in
	if err := c.signInIfNeeded(ctx, page, nil); err != nil {
		return err
	}
	// Scrolling fires lazy requests, so skip it on out-of-scope pages.
	if c.options.MaxScrollSteps > 0 {
		if info, infoErr := page.Info(); infoErr == nil && (c.options.ScopeValidator == nil || c.options.ScopeValidator(info.URL)) {
			if _, scrollErr := c.revealLazyContent(page); scrollErr != nil && ctx.Err() != nil {
				return ctx.Err()
			}
		}
	}

	newState, err := newPageState(page, cause)
	if err != nil {
		return err
	}
	newState.OriginID = origin.UniqueID

	if c.options.ScopeValidator != nil && !c.options.ScopeValidator(newState.URL) {
		c.logger.Debug("Skipping eager destination walk - out of scope",
			slog.String("url", newState.URL),
		)
		// routes from the destination's scripts belong to a page the crawl
		// does not explore; left pending, the next page would resolve them.
		// The crawlFn defer cannot help here: it only discards before its own
		// drain, which already ran.
		c.spaRoutes.discard()
		return c.crawlGraph.AddPageState(*newState)
	}
	if c.overExplosionBudget(newState) {
		// reached, so it stays in the graph; only its links are not explored.
		// Dropped rather than resolved against a later page, like the crawlFn
		// branch this mirrors.
		c.spaRoutes.discard()
		return c.crawlGraph.AddPageState(*newState)
	}

	navigations, err := page.FindNavigations()
	if err != nil {
		if addErr := c.crawlGraph.AddPageState(*newState); addErr != nil {
			return addErr
		}
		c.spaRoutes.discard()
		return err
	}
	// resolve the routes of the scripts the destination loaded against the
	// destination itself, like its own crawlFn would: left pending, a later
	// page would drain them and resolve them against the wrong URL
	drainedRoutes = true
	navigations = append(c.spaRouteActions(page, newState.URL), navigations...)
	linkBase := c.linkBase(page, newState.URL)
	for _, nav := range navigations {
		key := navigationKey(nav)
		if _, ok := c.uniqueActions[key]; ok {
			continue
		}
		c.uniqueActions[key] = struct{}{}
		if nav.Element != nil && isLogoutPage(nav.Element) {
			continue
		}
		nav.OriginID = newState.UniqueID
		nav.Depth = newState.Depth
		if nav.Type != types.ActionTypeFillForm {
			// the same enqueue guards ordinary discovery applies: a form
			// submit landing on a pagination chain would otherwise re-enqueue
			// every page of it past the filters the crawl configured
			if c.similarLinkFollowed(nav, linkBase) {
				c.logger.Debug("Skipping navigation to a similar URL",
					slog.String("url", nav.Element.Attributes["href"]),
				)
				continue
			}
			if !c.acceptLinkIdentity(nav, newState.URL) {
				c.logger.Debug("Skipping navigation as link identity budget exhausted",
					slog.Any("navigation", nav),
				)
				continue
			}
		}
		if err := c.crawlQueue.Offer(nav); err != nil {
			return err
		}
	}
	return c.crawlGraph.AddPageState(*newState)
}

var ErrNoCrawlingAction = errors.New("no more actions to crawl")

func navigationKey(nav *types.Action) string {
	hash := nav.Hash()
	if nav.Element != nil && nav.Element.Href != "" {
		return hash + "|" + nav.Element.Href
	}
	return hash
}

func (c *Crawler) crawlFn(ctx context.Context, action *types.Action, page *browser.BrowserPage, originalPage *rod.Page) error {
	drainedRoutes := false
	defer func() {
		if !drainedRoutes {
			c.spaRoutes.discard()
		}
		page.SetPage(originalPage)
		c.launcher.PutBrowserToPool(page)
	}()

	currentPageHash, _, err := getPageHash(page)
	if err != nil {
		return err
	}

	c.logger.Debug("Processing action - current state",
		slog.String("current_page_hash", currentPageHash),
		slog.String("action_origin_id", action.OriginID),
		slog.String("action", action.String()),
	)

	// A load-URL action can navigate directly. Replaying history to reach its
	// origin wastes the crawl budget, especially after an authentication flow.
	if action.Type != types.ActionTypeLoadURL && action.OriginID != "" && action.OriginID != currentPageHash {
		c.logger.Debug("Need to navigate back to origin",
			slog.String("from", currentPageHash),
			slog.String("to", action.OriginID),
		)
		newPageHash, err := c.navigateBackToStateOrigin(ctx, action, page, currentPageHash)
		if err != nil {
			return err
		}
		// Refresh the page hash
		currentPageHash = newPageHash
	}

	// Check the action and do actions based on action type
	if c.diagnostics != nil {
		if err := c.diagnostics.LogAction(action); err != nil {
			return err
		}
	}
	if err := c.executeQueuedAction(ctx, action, page); err != nil {
		return err
	}

	// Check for captcha pages after navigation and attempt to solve them.
	// On success, wait for the page to settle and re-enter crawlFn so navigation
	// discovery runs on the post-solve page instead of the captcha page.
	if c.options.CaptchaHandler != nil {
		html, htmlErr := page.HTML()
		if htmlErr == nil {
			handled, solveErr := c.options.CaptchaHandler.HandleIfCaptcha(ctx, page.Page, html)
			if solveErr != nil {
				gologger.Warning().Msgf("captcha solving failed: %s", solveErr)
			}
			if handled && solveErr == nil {
				_ = page.WaitPageLoadHeurisitics()
			}
			if handled {
				// Skip navigation discovery on captcha pages — the discovered
				// links/forms belong to the captcha widget, not the real page.
				return nil
			}
		}
	}

	if err := c.signInIfNeeded(ctx, page, action); err != nil {
		return err
	}

	// Scrolling fires lazy requests, so skip it on out-of-scope pages.
	if c.options.MaxScrollSteps > 0 {
		if info, infoErr := page.Info(); infoErr == nil && (c.options.ScopeValidator == nil || c.options.ScopeValidator(info.URL)) {
			if _, scrollErr := c.revealLazyContent(page); scrollErr != nil && ctx.Err() != nil {
				return ctx.Err()
			}
		}
	}

	pageState, err := newPageState(page, action)
	if err != nil {
		return err
	}
	if c.diagnostics != nil {
		if err := c.diagnostics.LogPageState(pageState, diagnostics.PostActionPageState); err != nil {
			return err
		}
	}
	pageState.OriginID = currentPageHash
	// a URL loads from any page, so its state hangs off the blank one; chaining
	// it to the page open before would make every replay to it load that page
	// and all the URLs loaded before it first
	if action.Type == types.ActionTypeLoadURL {
		pageState.OriginID = emptyPageHash
	}

	if c.options.ScopeValidator != nil {
		if !c.options.ScopeValidator(pageState.URL) {
			c.logger.Debug("Skipping navigation collection - current page is out of scope",
				slog.String("url", pageState.URL),
			)
			// routes from this page's scripts belong to an app the crawl does
			// not explore; left pending, the next page would resolve them
			c.spaRoutes.discard()
			if c.crawlQueue.Size() == 0 {
				return ErrNoCrawlingAction
			}
			return nil
		}
	}

	if c.overExplosionBudget(pageState) {
		// The location was reached, so it stays in the graph and its paths;
		// only its links are not explored.
		if err := c.crawlGraph.AddPageState(*pageState); err != nil {
			return err
		}
		// dropped rather than resolved against a later page; a page like this
		// one was crawled before and loaded the same scripts first
		c.spaRoutes.discard()
		c.logger.Debug("Skipping navigation collection - explosion budget exhausted",
			slog.String("url", pageState.URL),
			slog.Uint64("simhash", pageState.SimHash),
		)
		if c.crawlQueue.Size() == 0 {
			return ErrNoCrawlingAction
		}
		return nil
	}

	navigations, err := page.FindNavigations()
	if err != nil {
		return err
	}

	// Log navigations for diagnostics
	if c.diagnostics != nil {
		screenshotState, err := page.Screenshot(false, &proto.PageCaptureScreenshot{
			Format: proto.PageCaptureScreenshotFormatPng,
		})
		if err != nil {
			c.logger.Error("Failed to take screenshot", slog.String("error", err.Error()))
		}
		if err := c.diagnostics.LogPageStateScreenshot(pageState.UniqueID, screenshotState); err != nil {
			c.logger.Error("Failed to log page state screenshot", slog.String("error", err.Error()))
		}
		if err := c.diagnostics.LogNavigations(pageState.UniqueID, navigations); err != nil {
			c.logger.Error("Failed to log navigations", slog.String("error", err.Error()))
		}
	}

	linkBase := c.linkBase(page, pageState.URL)
	// route loads go first: they need nothing on screen, while a dialog over the
	// page can fail every click and stop the crawl before it reaches them
	drainedRoutes = true
	navigations = append(c.spaRouteActions(page, pageState.URL), navigations...)
	var formActions []*types.Action
	for _, nav := range navigations {
		key := navigationKey(nav)
		if _, ok := c.uniqueActions[key]; ok {
			continue
		}
		c.uniqueActions[key] = struct{}{}

		// Check if the element we have is a logout page
		if nav.Element != nil && isLogoutPage(nav.Element) {
			c.logger.Debug("Skipping Found logout page",
				slog.String("url", nav.Element.Attributes["href"]),
			)
			continue
		}
		if nav.Type == types.ActionTypeFillForm {
			// form actions are eager-dispatched below (reverse DOM order)
			nav.OriginID = pageState.UniqueID
			nav.Depth = pageState.Depth
			formActions = append(formActions, nav)
			continue
		}
		if c.similarLinkFollowed(nav, linkBase) {
			c.logger.Debug("Skipping navigation to a similar URL",
				slog.String("url", nav.Element.Attributes["href"]),
			)
			continue
		}
		if !c.acceptLinkIdentity(nav, pageState.URL) {
			c.logger.Debug("Skipping navigation as link identity budget exhausted",
				slog.Any("navigation", nav),
			)
			continue
		}
		nav.OriginID = pageState.UniqueID
		// the depth of the page the link was found on, so -d stops the crawl
		// following a link found on a page that is already at the limit
		nav.Depth = pageState.Depth

		c.logger.Debug("Got new navigation",
			slog.Any("navigation", nav),
		)
		if err := c.crawlQueue.Offer(nav); err != nil {
			return err
		}
	}

	// Form actions are dispatched eagerly here instead of being queued
	// (found on marginalia.testinvicti.com): the FIFO action queue floods with
	// page loads, FillForm actions end up behind dozens of them, and the crawl
	// budget (max exchanges / idle timeout) expires before they are reached -
	// the browser-level submit never runs, so JS-intercepted forms (login /
	// register / review forms posting via fetch) yield zero POST exchanges.
	// Forms are bound to the page state they were discovered on, so dispatch
	// them right away in reverse DOM order: the last form on a page is usually
	// the content form (login / register / review) while the header search form
	// comes last, and once one submit navigates the page the remaining form
	// elements are stale. Page drift for queued actions is already handled by
	// navigateBackToStateOrigin. Nothing is dispatched when AutomaticFormFill
	// is off (same net effect as the queued no-op path).
	// record this page's state before eager form processing: already-queued
	// links carry pageState.UniqueID as their OriginID and the destination walk
	// below chains its edge from it, so the graph needs the origin vertex first
	if err := c.crawlGraph.AddPageState(*pageState); err != nil {
		return err
	}

	if c.options.AutomaticFormFill && len(formActions) > 0 {
		var eagerErr error
		var drifted bool
		var lastDispatched *types.Action
		// the action whose submit the destination walk records as its cause:
		// the last one that navigated the page or rewrote its document
		var lastWalked *types.Action
		for i := len(formActions) - 1; i >= 0 && !drifted; i-- {
			nav := formActions[i]
			// depth parity with the queue path, which checks the same
			// condition when it pops the action
			if c.options.MaxDepth > 0 && nav.Depth > c.options.MaxDepth {
				// back to the queue: the pop-time depth check skips it like
				// any other action collected beyond the depth budget
				if err := c.crawlQueue.Offer(nav); err != nil {
					return err
				}
				continue
			}
			// per-domain page budget parity with the queue path, which
			// reserves a page for the navigation target of every action it
			// runs: a form submit can navigate the browser to the form target
			if !c.allowsNavigation(nav) {
				c.logger.Debug("Skipping eager form fill past the per-domain page limit",
					slog.String("form", nav.Form.ID),
				)
				continue
			}
			// queued-action semantics: pacing (WaitRequest) with the reserved
			// page refunded when the wait ends the action, action hooks, and
			// the fill itself
			lastDispatched = nav
			if err := c.executeQueuedAction(ctx, nav, page); err != nil {
				c.logger.Debug("eager form fill failed",
					slog.String("form", nav.Form.ID),
					slog.String("error", err.Error()),
				)
				eagerErr = err
			}
			// the submit may have navigated the page (native submit or login
			// redirect), on success or failure alike: the remaining forms of
			// this page are stale and go back to the queue, whose
			// navigateBackToStateOrigin restores their origin before they run
			infoURL := ""
			if info, ierr := page.Info(); ierr == nil {
				infoURL = info.URL
			}
			driftedNow := infoURL != "" && infoURL != pageState.URL
			docRewritten := false
			if !driftedNow && infoURL != "" {
				// a submit can also replace the document at the same URL (a
				// POST result page, a dashboard behind a login). The queued
				// path explored those through the crawlFn that ran the action,
				// so a changed document state drifts the same way a changed
				// URL does: the remaining forms are stale on it, and its links
				// were never discovered
				if h, live, herr := getPageHash(page); herr == nil && h != pageState.UniqueID {
					driftedNow = true
				} else if herr == nil && live != nil && live.DOM != pageState.DOM {
					// the normalizer strips attributes, among them href, so a
					// response that rewrites them keeps the same state ID while
					// changing what discovery can find (an empty href that
					// became a link). The element structure is unchanged - the
					// remaining forms' locators still resolve - so the forms
					// stay put and only the destination is walked again
					docRewritten = true
				}
			}
			if driftedNow {
				for j := i - 1; j >= 0; j-- {
					if err := c.crawlQueue.Offer(formActions[j]); err != nil {
						return err
					}
				}
				drifted = true
			} else if err := c.enqueueNonNavigatingSubmitRoutes(page, pageState); err != nil {
				return err
			}
			walkNow := driftedNow || docRewritten
			if walkNow {
				lastWalked = lastDispatched
			}
		}
		if lastWalked != nil {
			// walk the post-submit destination: capture its state, discover
			// its navigations and keep the graph edge, so the page the last
			// submit landed on is explored even when the action queue is empty
			if err := c.walkDestination(ctx, page, pageState, lastWalked); err != nil {
				c.logger.Debug("eager form destination walk failed",
					slog.String("error", err.Error()),
				)
				if eagerErr == nil {
					// the submit succeeded but the destination's discovery
					// was lost: surface it anyway so the run loop's failure
					// accounting sees a walk that keeps failing
					eagerErr = err
				}
			}
		}
		if eagerErr != nil {
			// surface one failure per page so the run loop charges
			// MaxFailureCount for a page whose forms all fail
			return eagerErr
		}
	}

	// TODO: Check if the page opened new sub pages and if so capture their
	// navigation as well as close them so the state change can work.

	if len(navigations) == 0 && c.crawlQueue.Size() == 0 {
		return ErrNoCrawlingAction
	}
	return nil
}

// enqueueNonNavigatingSubmitRoutes resolves the script routes loaded by a
// submit that stayed on its origin page against that page.
func (c *Crawler) enqueueNonNavigatingSubmitRoutes(page *browser.BrowserPage, pageState *types.PageState) error {
	for _, nav := range c.spaRouteActions(page, pageState.URL) {
		key := navigationKey(nav)
		if _, ok := c.uniqueActions[key]; ok {
			continue
		}
		c.uniqueActions[key] = struct{}{}
		nav.OriginID = pageState.UniqueID
		nav.Depth = pageState.Depth
		if c.similarLinkFollowed(nav, pageState.URL) {
			c.logger.Debug("Skipping navigation to a similar URL",
				slog.String("url", nav.Input),
			)
			continue
		}
		if !c.acceptLinkIdentity(nav, pageState.URL) {
			c.logger.Debug("Skipping navigation as link identity budget exhausted",
				slog.Any("navigation", nav),
			)
			continue
		}
		if err := c.crawlQueue.Offer(nav); err != nil {
			return err
		}
	}
	return nil
}

// revealLazyContent scrolls page to load lazy content when MaxScrollSteps is
// set and reports whether it scrolled at all. Failures are logged and
// returned so callers can check for cancellation.
func (c *Crawler) revealLazyContent(page *browser.BrowserPage) (bool, error) {
	if c.options.MaxScrollSteps <= 0 {
		return false, nil
	}
	steps, err := page.RevealLazyContent(c.options.MaxScrollSteps, 300*time.Millisecond)
	if err != nil {
		c.logger.Debug("Could not complete lazy-content scrolling", slog.String("error", err.Error()))
		return steps > 0, err
	}
	c.logger.Debug("Lazy-content scrolling complete", slog.Int("steps", steps))
	return steps > 0, nil
}

var ErrElementNotVisible = errors.New("element not visible")

// executeCrawlStateAction runs one action for a path that is replaying steps the
// crawl already visited: shortest-path navigation and -rewalk-sample. Such a
// step does not move the -mdp budget, which the crawl queue spent when it first
// queued it.
func (c *Crawler) executeCrawlStateAction(ctx context.Context, action *types.Action, page *browser.BrowserPage) error {
	// every queued and replayed crawl-state action passes through here, so the
	// request limits sit here for the state crawler (interactive mode calls
	// waitForNavigation directly on its own navigations and clicks)
	if err := c.waitForNavigation(ctx, action, page); err != nil {
		return err
	}
	return runWithActionHooks(c.options.Hooks, page, action, func() error {
		return c.dispatchCrawlAction(ctx, action, page, false)
	})
}

// executeQueuedAction runs an action the crawl queue charged a -mdp page for, so
// a hidden link it follows moves that charge to the page it actually loads.
func (c *Crawler) executeQueuedAction(ctx context.Context, action *types.Action, page *browser.BrowserPage) error {
	// a queued action is the request the crawl sends, so it waits for the same
	// request limits a replayed one does; the -mdp slot it reserved is returned
	// when the wait ends the action before it navigates
	if err := c.waitForNavigation(ctx, action, page); err != nil {
		if host := hostOfURL(c.navigationTarget(action)); host != "" && c.options.MaxDomainPages > 0 {
			c.releaseDomainPage(host)
		}
		return err
	}
	return runWithActionHooks(c.options.Hooks, page, action, func() error {
		return c.dispatchCrawlAction(ctx, action, page, true)
	})
}

func (c *Crawler) dispatchCrawlAction(ctx context.Context, action *types.Action, page *browser.BrowserPage, queued bool) error {
	var err error
	switch action.Type {
	case types.ActionTypeLoadURL:
		if err := c.navigateWithRetries(ctx, page, action.Input); err != nil {
			return err
		}
		if err = page.WaitPageLoadHeurisitics(); err != nil {
			return err
		}
	case types.ActionTypeFillForm:
		form := action.Form
		if c.options.AutomaticFormFill && page != nil {
			if live, err := liveForm(page, form); err == nil && live != nil {
				form = live
			}
		}
		if err := c.processForm(ctx, page, form); err != nil {
			return err
		}
		if err = page.WaitPageLoadHeurisitics(); err != nil {
			return err
		}
	case types.ActionTypeLeftClick, types.ActionTypeLeftClickDown:
		if c.refusesAction(action) {
			c.logger.Debug("Skipping click on element that looks destructive",
				slog.String("element", action.Element.String()),
			)
			return nil
		}
		pTimeout := page.Timeout(c.options.PageMaxTimeout)
		element, err := pTimeout.ElementX(action.Element.XPath)
		if err != nil {
			return err
		}
		// a neutral submit control can still post to a destructive target, which
		// only the browser resolves
		if !c.options.AllowDestructiveActions && isDestructiveSubmitTarget(element) {
			c.logger.Debug("Skipping click on control whose submit target looks destructive",
				slog.String("element", action.Element.String()),
			)
			return nil
		}

		// checked before scrolling, since ScrollIntoView waits for a
		// display:none element to become visible until the page times out
		visible, err := element.Visible()
		if err != nil {
			return err
		}
		if !visible {
			return c.followHiddenLink(page, action.Element, element, queued)
		}
		if err := element.Timeout(c.options.PageMaxTimeout).ScrollIntoView(); err != nil {
			return err
		}

		interactable, err := element.Interactable()
		if err != nil {
			if isUnclickable(err) {
				return c.followHiddenLink(page, action.Element, element, queued)
			}
			return err
		}
		if interactable == nil {
			return c.followHiddenLink(page, action.Element, element, queued)
		}

		// a page can rewrite a link's href after it was queued, so a recovery
		// reload after the click lands on a login form uses the live target
		if action.Element != nil && strings.EqualFold(action.Element.TagName, "A") {
			if href, err := element.Property("href"); err == nil {
				if target, ok := resolveHTTPLink(href.Str(), ""); ok {
					action.Element.Href = target
				} else {
					action.Element.Href = ""
				}
			}
		}

		if err := element.Click(proto.InputMouseButtonLeft, 1); err != nil {
			return err
		}
		if err = page.WaitPageLoadHeurisitics(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown action type: %v", action.Type)
	}

	return nil
}

// navigateWithRetries retries queued page loads only for transport failures.
// -retry must not repeat a slow page operation after its deadline or a caller
// cancellation, and it must not retry application-level navigation failures.
func (c *Crawler) navigateWithRetries(ctx context.Context, page *browser.BrowserPage, url string) error {
	return c.navigateWithRetriesFunc(ctx, page.GetContext(), url, func() error {
		return page.Timeout(c.options.PageMaxTimeout).Navigate(url)
	})
}

func (c *Crawler) navigateWithRetriesFunc(ctx, pageCtx context.Context, url string, navigate func() error) error {
	attempts := 1 + max(c.options.Retries, 0)
	var err error
	for attempt := 1; attempt <= attempts; attempt++ {
		err = navigate()
		if err == nil || !isRetryableNavigationError(err) || attempt == attempts {
			return err
		}
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if pageCtx != nil && pageCtx.Err() != nil {
			return pageCtx.Err()
		}
		if c.logger != nil {
			c.logger.Debug("Retrying a failed page load",
				slog.String("url", url),
				slog.Int("attempt", attempt),
				slog.Int("retries", c.options.Retries),
				slog.String("error", err.Error()),
			)
		}
	}
	return err
}

// isRetryableNavigationError limits retries to Chrome's transport-level
// navigation failures. Timeouts, cancellations, certificate failures and
// malformed or unsupported URLs are deliberately not retried.
func isRetryableNavigationError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var navigationErr *rod.NavigationError
	if !errors.As(err, &navigationErr) {
		return false
	}
	switch navigationErr.Reason {
	case "net::ERR_CONNECTION_RESET", "net::ERR_CONNECTION_CLOSED",
		"net::ERR_CONNECTION_REFUSED", "net::ERR_ADDRESS_UNREACHABLE",
		"net::ERR_NETWORK_CHANGED", "net::ERR_INTERNET_DISCONNECTED",
		"net::ERR_TUNNEL_CONNECTION_FAILED":
		return true
	default:
		return false
	}
}

// isUnclickable reports whether err means the element is on the page but a
// click cannot reach it.
func isUnclickable(err error) bool {
	var covered *rod.CoveredError
	var noPointer *rod.NoPointerEventsError
	var noShape *rod.InvisibleShapeError
	return errors.As(err, &covered) || errors.As(err, &noPointer) || errors.As(err, &noShape)
}

// followHiddenLink loads a link's URL directly when the link cannot be clicked,
// such as one inside a CSS hover dropdown, so it is still visited.
func (c *Crawler) followHiddenLink(page *browser.BrowserPage, element *types.HTMLElement, live *rod.Element, queued bool) error {
	if element == nil || element.TagName != "A" {
		return ErrElementNotVisible
	}
	// the href property is what a click would load, resolved against any <base>
	href, err := live.Property("href")
	if err != nil {
		return ErrElementNotVisible
	}
	target, ok := resolveHTTPLink(href.Str(), "")
	if !ok || (c.options.ScopeValidator != nil && !c.options.ScopeValidator(target)) {
		return ErrElementNotVisible
	}
	// the gate judged the element as it was collected; this loads the live href,
	// which the page can rewrite in between, so the target that is loaded is
	// judged as well, with the classifier the gate used for a link
	if !c.options.AllowDestructiveActions && isDestructiveURL(target) {
		c.logger.Debug("Skipping hidden link whose live target looks destructive",
			slog.String("url", target),
		)
		// an intentional skip, like the other destructive gates: the action ends
		// here, but it is not a failure that counts against MaxFailureCount
		return nil
	}
	// the queue charged the href it collected, and this loads the live one, so
	// the budget follows the destination that is actually loaded. A replay was
	// never charged, so it moves nothing and is not gated here.
	if queued && !c.reconcileDomainPage(element.Href, target) {
		c.logger.Debug("Skipping hidden link past the per-domain page limit",
			slog.String("collected", element.Href),
			slog.String("url", target),
			slog.Int("max_domain_pages", c.options.MaxDomainPages),
		)
		return nil
	}
	element.Href = target
	if err := page.Timeout(c.options.PageMaxTimeout).Navigate(target); err != nil {
		return err
	}
	return page.WaitPageLoadHeurisitics()
}

// linkBase is the URL that relative links on page resolve against, which a
// <base href> can move away from the page URL.
func (c *Crawler) linkBase(page *browser.BrowserPage, pageURL string) string {
	if c.options.URLFingerprint == nil {
		return pageURL
	}
	base, err := page.Eval(`() => document.baseURI`)
	if err != nil {
		return pageURL
	}
	return baseOrPage(base.Value.Str(), pageURL)
}

// baseOrPage returns the document base URI, or pageURL when it is empty.
func baseOrPage(baseURI, pageURL string) string {
	if baseURI == "" {
		return pageURL
	}
	return baseURI
}

// similarLinkFollowed reports whether nav is a link to a URL similar to one
// already followed, and records it otherwise.
func (c *Crawler) similarLinkFollowed(nav *types.Action, baseURL string) bool {
	if c.options.URLFingerprint == nil || nav.Element == nil || nav.Element.TagName != "A" {
		return false
	}
	target, ok := resolveHTTPLink(nav.Element.Attributes["href"], baseURL)
	if !ok {
		return false
	}
	return !c.markSimilarURL(target)
}

// markSimilarURL records the similar-URL key of rawURL and reports whether it
// was new. It is a no-op that reports true when -fsu is off.
func (c *Crawler) markSimilarURL(rawURL string) bool {
	if c.options.URLFingerprint == nil {
		return true
	}
	key := c.options.URLFingerprint(rawURL)
	if _, followed := c.similarLinks[key]; followed {
		return false
	}
	c.similarLinks[key] = struct{}{}
	return true
}

// resolveHTTPLink resolves href against pageURL, keeping only http(s) targets.
func resolveHTTPLink(href, pageURL string) (string, bool) {
	if href == "" {
		return "", false
	}
	target, err := url.Parse(href)
	if err != nil || (target.Scheme != "" && target.Scheme != "http" && target.Scheme != "https") {
		return "", false
	}
	base, err := url.Parse(pageURL)
	if err != nil {
		return "", false
	}
	return base.ResolveReference(target).String(), true
}

func (c *Crawler) runRecordedAuthFlow(ctx context.Context) error {
	page, err := c.launcher.GetPageFromPool()
	if err != nil {
		return err
	}
	defer c.launcher.PutBrowserToPool(page)

	originalPage := page.CurrentPage()
	defer func() {
		page.SetPage(originalPage)
	}()
	page.SetPage(originalPage.Context(ctx))

	replaySteps, loginURL := auth.StepsAfterFirstNavigateURL(c.options.AuthSteps)
	if loginURL == "" {
		return errors.New("recorded auth flow must contain a navigate step")
	}
	if len(replaySteps) == 0 {
		return errors.New("recorded auth flow contains no actions after its navigate step")
	}
	c.logger.Info("Replaying recorded auth flow",
		slog.Int("steps", len(replaySteps)),
		slog.String("url", loginURL),
	)

	settle := c.options.PageMaxTimeout
	if settle <= 0 {
		settle = 30 * time.Second
	}

	// Establish the anonymous baseline after loading the login page. Taking the
	// snapshot before navigation would mistake CSRF/consent cookies created by
	// the login page for proof that authentication succeeded.
	if err := page.Navigate(loginURL); err != nil {
		return errors.Wrap(err, "recorded auth flow could not open login page")
	}
	_ = page.WaitLoad()
	before, err := auth.CaptureSessionState(page.Page)
	if err != nil {
		return err
	}

	if err := auth.RunLoginSteps(ctx, page.Page, replaySteps, c.options.AuthUsername, c.options.AuthPassword, settle); err != nil {
		return errors.Wrap(err, "recorded auth flow failed")
	}

	after, err := auth.CaptureSessionState(page.Page)
	if err != nil {
		return err
	}
	if auth.SessionStateChanged(before, after) || auth.HasTerminalVisibleAssertion(replaySteps) {
		currentURL := ""
		if info, infoErr := page.Info(); infoErr == nil {
			currentURL = info.URL
		}
		c.markLoggedIn(postLoginOrigin(currentURL, loginURL))
		c.logger.Info("Recorded auth flow established an authenticated session")
		return nil
	}

	// A replay can execute every click successfully while the application
	// rejects stale captured credentials. Try the classifier-based login on the
	// page that rejected the recording before giving up.
	c.logger.Warn("Recorded auth flow completed without establishing a session; trying auto-login fallback")
	if c.options.AuthUsername != "" && c.options.DitClassifier != nil {
		if html, htmlErr := page.HTML(); htmlErr == nil {
			submittedForm, loginErr := c.tryAutoLogin(ctx, page, html)
			if loginErr != nil {
				return loginErr
			}
			if submittedForm != nil {
				_ = page.WaitPageLoadHeurisitics()
				c.waitForLoginResult(page, submittedForm)
				fallback, cookieErr := auth.CaptureSessionState(page.Page)
				if cookieErr != nil {
					return cookieErr
				}
				if !loginFormPresent(page, submittedForm) && auth.SessionStateChanged(before, fallback) {
					currentURL := ""
					if info, infoErr := page.Info(); infoErr == nil {
						currentURL = info.URL
					}
					c.markLoggedIn(postLoginOrigin(currentURL, loginURL))
					c.logger.Info("Auto-login fallback established an authenticated session")
					return nil
				}
			}
		}
	}

	return errors.New("recorded auth flow did not establish authenticated browser state")
}

// loginState returns the sign-in fields under the lock.
func (c *Crawler) loginState() (loggedIn, rejected bool, host string) {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	return c.loggedIn, c.loginRejected, c.loginHost
}

// markLoggedIn records a session and keeps the first login origin.
func (c *Crawler) markLoggedIn(origin string) {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	c.loggedIn = true
	if c.loginHost == "" {
		c.loginHost = origin
	}
}

// clearLoggedIn forgets a session that was not confirmed as signed in.
func (c *Crawler) clearLoggedIn() {
	c.loginMu.Lock()
	c.loggedIn = false
	c.loginHost = ""
	c.loginMu.Unlock()
}

func (c *Crawler) markLoginConfirmed() {
	c.loginMu.Lock()
	c.loginConfirmed = true
	c.loginMu.Unlock()
}

func (c *Crawler) isLoginConfirmed() bool {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()
	return c.loginConfirmed
}

func (c *Crawler) markLoginRejected() {
	c.loginMu.Lock()
	c.loginRejected = true
	c.loginMu.Unlock()
}

// signInIfNeeded signs in when this page is the first login page or a later
// password field in scope means the session ended.
func (c *Crawler) signInIfNeeded(ctx context.Context, page *browser.BrowserPage, action *types.Action) error {
	if c.options.AuthUsername == "" || c.options.DitClassifier == nil {
		return nil
	}
	info, err := page.Info()
	if err != nil {
		return nil
	}
	if c.options.ScopeValidator != nil && !c.options.ScopeValidator(info.URL) {
		return nil
	}
	// once signed in, a password field in scope means the session ended: the
	// app sent a request without one to its login page
	if loggedIn, _, _ := c.loginState(); loggedIn && !hasPasswordField(page) {
		return nil
	}
	if !c.canSignIn(info.URL) {
		return nil
	}
	return c.signIn(ctx, page, action, info.URL)
}

// canSignIn reports whether auto-login may run on the page at pageURL. After a
// session is established, only its own host may receive the credentials, and
// once the app rejects them they are not sent again.
func (c *Crawler) canSignIn(pageURL string) bool {
	loggedIn, rejected, host := c.loginState()
	if rejected {
		return false
	}
	if loggedIn && host != "" && originOfURL(pageURL) != host {
		return false
	}
	return true
}

// signIn fills and submits the login form on page, and counts the crawl as
// signed in when the login form is gone, so a rejected login that re-sets a
// cookie is still rejected and an accepted login that keeps the same cookie
// still counts. The page the action was loading sent the crawler here, so it is
// loaded again once signed in, when the action names its URL.
func (c *Crawler) signIn(ctx context.Context, page *browser.BrowserPage, action *types.Action, pageURL string) error {
	if !c.canSignIn(pageURL) {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	html, err := page.HTML()
	if err != nil {
		return nil
	}
	before, beforeErr := auth.CaptureSessionState(page.Page)
	submittedForm, err := c.tryAutoLogin(ctx, page, html)
	if err != nil {
		return err
	}
	if submittedForm == nil {
		return nil
	}
	_ = page.WaitPageLoadHeurisitics()
	c.waitForLoginResult(page, submittedForm)
	after, afterErr := auth.CaptureSessionState(page.Page)
	if loginFormPresent(page, submittedForm) {
		c.markLoginRejected()
		c.logger.Warn("Auto-login did not establish a session", slog.String("url", pageURL))
		return nil
	}
	wasLoggedIn, _, _ := c.loginState()
	if wasLoggedIn {
		c.logger.Info("Session ended, signed in again", slog.String("url", pageURL))
	} else {
		c.logger.Info("Auto-login established a session", slog.String("url", pageURL))
	}
	c.markLoggedIn(originOfURL(pageURL))
	target := ""
	// a click the destructive guard refused was not followed, so its link is
	// not loaded after sign-in either
	if !c.refusesAction(action) {
		target = c.actionTarget(action)
	}
	if target == "" || (c.options.ScopeValidator != nil && !c.options.ScopeValidator(target)) {
		// a login that keeps its cookie has no session state change, so only a
		// 4xx answer from the page the submit landed on marks it rejected: keep
		// the session counted and sign in again when the session ends
		if status, known := loginPageStatus(page); known && status >= 400 && status < 500 &&
			(beforeErr != nil || afterErr != nil || !auth.SessionStateChanged(before, after)) {
			c.markLoginRejected()
			c.logger.Warn("Auto-login did not establish a session", slog.String("url", pageURL))
		}
		return nil
	}
	// a protected URL can serve the login form and redirect elsewhere after
	// login, so only the post-login location tells whether target is already
	// loaded
	postLoginURL := ""
	if info, infoErr := page.Info(); infoErr == nil {
		if sameStateURL(info.URL, target) {
			// the login landed on the target; a rejection page served at the
			// login URL itself must not confirm
			if !sameStateURL(target, pageURL) {
				c.markLoginConfirmed()
			}
			return nil
		}
		postLoginURL = info.URL
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	recovery := &types.Action{Type: types.ActionTypeLoadURL, Input: target}
	if err := c.waitForNavigation(ctx, recovery, page); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.navigateWithRetries(ctx, page, target); err != nil {
		return err
	}
	if err := page.WaitPageLoadHeurisitics(); err != nil {
		return err
	}
	// another password form on the target, such as a change-password page, is
	// no sign of a rejected login: only the form that was submitted is
	forms, formsErr := page.GetAllForms()
	if formsErr != nil {
		return nil
	}
	if !loginFormListed(forms, nil, submittedForm) {
		c.markLoginConfirmed()
		return nil
	}
	// the reloaded page still lists the submitted login form
	if !sameStateURL(target, pageURL) {
		if c.isLoginConfirmed() {
			// a confirmed session sent to the login page is a restricted page:
			// keep the session and the sign-in
			c.logger.Info("Page redirected to login after a confirmed sign-in, keeping session", slog.String("url", target))
			return nil
		}
		// the app sent the target to its login page again, so the form that
		// vanished was a rejection page, not a session: stop sending the password
		c.markLoginRejected()
		c.logger.Warn("Auto-login did not establish a session", slog.String("url", pageURL))
		return nil
	}
	// the target is the page the login form was on and it still lists the
	// submitted form: only a session state change proves the login was accepted
	if beforeErr != nil || afterErr != nil {
		if !wasLoggedIn {
			c.clearLoggedIn()
		}
		c.logger.Warn("Could not verify auto-login session state", slog.String("url", pageURL))
		return nil
	}
	if !auth.SessionStateChanged(before, after) {
		c.clearLoggedIn()
		c.markLoginRejected()
		c.logger.Warn("Auto-login did not establish a session", slog.String("url", pageURL))
		return nil
	}
	if postLoginURL == "" {
		return nil
	}
	// the target is the login page itself, which the app serves to a signed-in
	// browser too: continue from the page the login landed on
	if err := c.waitForNavigation(ctx, &types.Action{Type: types.ActionTypeLoadURL, Input: postLoginURL}, page); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.navigateWithRetries(ctx, page, postLoginURL); err != nil {
		return err
	}
	return page.WaitPageLoadHeurisitics()
}

// loginPageStatus returns the HTTP status of the page the login submit landed
// on, read from its navigation entry. A page that did not navigate or has no
// response status is unknown, so it never counts as a rejection.
func loginPageStatus(page *browser.BrowserPage) (int, bool) {
	if page == nil || page.Page == nil {
		return 0, false
	}
	value, err := page.Eval(`() => {
		const entries = performance.getEntriesByType("navigation");
		if (!entries || entries.length === 0) return 0;
		const status = entries[entries.length - 1].responseStatus;
		return typeof status === "number" ? status : 0;
	}`)
	if err != nil || value == nil {
		return 0, false
	}
	status := int(value.Value.Int())
	if status < 100 || status > 599 {
		return 0, false
	}
	return status, true
}

// waitForLoginResult gives an asynchronous login handler time to replace the
// submitted login form before the crawl judges whether sign-in worked.
func (c *Crawler) waitForLoginResult(page *browser.BrowserPage, submitted *types.HTMLForm) {
	timeout := 2 * time.Second
	// a slow login handler is judged by the page, up to the page timeout
	if c.options.PageMaxTimeout > timeout {
		timeout = c.options.PageMaxTimeout
	}
	deadline := time.Now().Add(timeout)
	for loginFormPresent(page, submitted) && time.Now().Before(deadline) {
		if page.Page != nil {
			if ctx := page.GetContext(); ctx != nil && ctx.Err() != nil {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// loginFormPresent reports whether the submitted login form is still on the
// page. A different password form, such as a change-password form, does not
// count as the login form.
func loginFormPresent(page *browser.BrowserPage, submitted *types.HTMLForm) bool {
	if submitted == nil {
		return hasPasswordField(page)
	}
	forms, err := page.GetAllForms()
	return loginFormListed(forms, err, submitted)
}

// loginFormListed reports whether forms still holds the submitted login form.
// A failed form read, such as an execution context destroyed by the
// navigation the submit started, counts as present: the result is not known
// yet, so the wait goes on instead of calling the sign-in accepted.
func loginFormListed(forms []*types.HTMLForm, err error, submitted *types.HTMLForm) bool {
	if err != nil {
		return true
	}
	for _, form := range forms {
		if sameLoginForm(form, submitted) {
			return true
		}
	}
	return false
}

// sameLoginForm matches the form the browser submits against a form on the
// page after submit. A rejected login can render the form again with a fresh
// action on every response, so the method and field names identify it.
func sameLoginForm(a, b *types.HTMLForm) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(a.Method), strings.TrimSpace(b.Method)) {
		return false
	}
	return sameFormFieldNames(formFieldNames(a), formFieldNames(b))
}

func formFieldNames(form *types.HTMLForm) map[string]struct{} {
	names := make(map[string]struct{})
	for _, field := range form.Elements {
		if field == nil || !strings.EqualFold(field.TagName, "INPUT") {
			continue
		}
		if name := field.Attributes["name"]; name != "" {
			names[name] = struct{}{}
		}
	}
	return names
}

func sameFormFieldNames(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for name := range a {
		if _, ok := b[name]; !ok {
			return false
		}
	}
	return true
}

// postLoginOrigin returns the origin of the page after login, falling back to
// the login URL when the page cannot report its location.
func postLoginOrigin(currentURL, fallbackURL string) string {
	if origin := originOfURL(currentURL); origin != "" {
		return origin
	}
	return originOfURL(fallbackURL)
}

// actionTarget is the URL an action loads: the URL of a page load, the href of
// a clicked link, which the page reports resolved, or the target of a form
// fill. An action that names no HTTP(S) target has none to reload.
func (c *Crawler) actionTarget(action *types.Action) string {
	target := c.navigationTarget(action)
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return target
	}
	return ""
}

func hasPasswordField(page *browser.BrowserPage) bool {
	// a hidden input, such as a closed login modal, is not a login form
	elements, err := page.Elements(`input[type="password"]`)
	if err != nil {
		return false
	}
	for _, element := range elements {
		if visible, visErr := element.Visible(); visErr == nil && visible {
			return true
		}
	}
	return false
}

func (c *Crawler) tryAutoLogin(ctx context.Context, page *browser.BrowserPage, html string) (*types.HTMLForm, error) {
	pageResult, err := c.options.DitClassifier.ExtractPageType(html)
	if err != nil || pageResult == nil {
		return nil, nil
	}
	forms, formsErr := page.GetAllForms()
	if formsErr != nil {
		c.logger.Debug("Could not collect forms for auto-login", slog.String("error", formsErr.Error()))
		return nil, nil
	}

	for _, form := range pageResult.Forms {
		if form.Type != "login" {
			continue
		}
		htmlForm := loginFormFor(form, forms)
		if htmlForm == nil {
			continue
		}

		pageURL := ""
		if info, err := page.Info(); err == nil {
			pageURL = info.URL
		}
		c.logger.Info("Login form detected, attempting auto-login",
			slog.String("url", pageURL),
		)

		filled := false
		for fieldName, fieldType := range form.Fields {
			var value string
			switch fieldType {
			case "password":
				value = c.options.AuthPassword
			default:
				value = c.options.AuthUsername
			}

			el, err := loginField(page, htmlForm, fieldName)
			if err != nil {
				c.logger.Debug("Could not find login field", slog.String("field", fieldName))
				continue
			}
			if err := replaceText(el, value); err != nil {
				c.logger.Debug("Could not fill login field", slog.String("field", fieldName))
				continue
			}
			filled = true
		}

		if !filled {
			continue
		}

		submitted, err := c.submitLoginForm(ctx, page, htmlForm)
		if err != nil {
			return nil, err
		}
		if submitted {
			c.logger.Debug("Auto-login form submitted")
			return htmlForm, nil
		}
	}
	return nil, nil
}

// loginFormFor returns the browser form whose fields match the form the HTML
// classifier found. Index pairing fails when the parser sees a form inside
// <template>, which the browser does not include in document.querySelectorAll,
// and when the browser appends div.form pseudoforms after the real forms.
func loginFormFor(form dit.FormResult, forms []*types.HTMLForm) *types.HTMLForm {
	if len(form.Fields) == 0 {
		return nil
	}
	for _, candidate := range forms {
		if candidate != nil && formHasFields(candidate, form.Fields) {
			return candidate
		}
	}
	return nil
}

func formHasFields(form *types.HTMLForm, fields map[string]string) bool {
	for name := range fields {
		found := false
		for _, field := range form.Elements {
			if field != nil && field.Attributes["name"] == name {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// loginField returns the input fieldName in form, so a page with another form
// above the login form does not fill the wrong field.
func loginField(page *browser.BrowserPage, form *types.HTMLForm, fieldName string) (*rod.Element, error) {
	for _, field := range form.Elements {
		if field == nil || field.XPath == "" || !strings.EqualFold(field.TagName, "INPUT") || field.Attributes["name"] != fieldName {
			continue
		}
		return page.ElementX(field.XPath)
	}
	return nil, errors.New("login field not found")
}

// submitLoginForm submits the form whose fields were filled, unless the
// destructive guard refuses it or its live target.
func (c *Crawler) submitLoginForm(ctx context.Context, page *browser.BrowserPage, form *types.HTMLForm) (bool, error) {
	submitter := loginSubmitControl(form)
	if submitter == nil {
		return false, nil
	}
	if !c.options.AllowDestructiveActions && isDestructiveForm(form, submitter) {
		c.logger.Debug("Skipping login form that looks destructive", slog.String("xpath", form.XPath))
		return false, nil
	}
	el, err := page.ElementX(submitter.XPath)
	if err != nil {
		return false, nil
	}
	if !c.options.AllowDestructiveActions && isDestructiveSubmitTarget(el) {
		c.logger.Debug("Skipping login form whose submit target looks destructive", slog.String("xpath", form.XPath))
		return false, nil
	}
	if loggedIn, _, loginHost := c.loginState(); loggedIn && loginHost != "" {
		pageURL := ""
		if info, infoErr := page.Info(); infoErr == nil {
			pageURL = info.URL
		}
		if !loginSubmitAllowed(form, pageURL, loggedIn, loginHost) {
			c.logger.Debug("Skipping login form on another origin", slog.String("xpath", form.XPath))
			return false, nil
		}
	}
	if c.options.WaitRequest != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		if err := ctx.Err(); err != nil {
			return false, err
		}
		host := hostOfURL(formSubmitTargetFor(form, submitter))
		if host == "" {
			if info, infoErr := page.Info(); infoErr == nil {
				host = hostOfURL(info.URL)
			}
		}
		if err := c.options.WaitRequest(ctx, host); err != nil {
			return false, err
		}
	}
	if err := el.Click(proto.InputMouseButtonLeft, 1); err != nil {
		return false, nil
	}
	return true, nil
}

var logoutPattern = regexp.MustCompile(`(?i)(log[\s-]?out|sign[\s-]?out|signout|deconnexion|cerrar[\s-]?sesion|sair|abmelden|uitloggen|ausloggen|exit|disconnect|terminate|end[\s-]?session|salir|desconectar|afmelden|wyloguj|logout|sign[\s-]?off)`)

func isLogoutPage(element *types.HTMLElement) bool {
	return logoutPattern.MatchString(element.TextContent) ||
		logoutPattern.MatchString(element.Attributes["href"])
}

// waitForNavigation applies the crawl's request limits before an action that
// sends a request to the site: a page load, a link click, or a form
// submission. The crawler queues links as clicks and forms as fills, so
// gating load_url alone would limit only the seed.
func (c *Crawler) waitForNavigation(ctx context.Context, action *types.Action, page *browser.BrowserPage) error {
	if c.options.WaitRequest == nil || action == nil {
		return nil
	}
	switch action.Type {
	case types.ActionTypeLoadURL:
	case types.ActionTypeLeftClick, types.ActionTypeLeftClickDown:
		// the destructive guard drops a click before the element is resolved, so
		// a click it refuses is not charged a navigation it never makes
		if c.refusesAction(action) {
			return nil
		}
	case types.ActionTypeFillForm:
		// a form is queued as a fill whether or not the crawl may fill it, and
		// processForm submits nothing when automatic form fill is off, when the
		// form has no submit control, or when the destructive guard refuses it,
		// so an action that sends nothing is not charged a navigation
		if !c.options.AutomaticFormFill || firstSubmitControl(action.Form) == nil || c.refusesAction(action) {
			return nil
		}
	default:
		return nil
	}
	return c.options.WaitRequest(ctx, c.actionHost(action, page))
}

// refusesAction reports whether the destructive guard drops this action before
// the browser is asked to do anything. The verdict is reached from the element
// the action carries, so the navigation gate can ask it without a page.
func (c *Crawler) refusesAction(action *types.Action) bool {
	if c.options.AllowDestructiveActions || action == nil {
		return false
	}
	switch action.Type {
	case types.ActionTypeLeftClick, types.ActionTypeLeftClickDown:
		return isDestructiveElement(action.Element)
	case types.ActionTypeFillForm:
		return isDestructiveForm(action.Form, firstSubmitControl(action.Form))
	}
	return false
}

// actionHost is the host an action sends the browser to, for the per-host rate
// limit: the target the action carries when it carries one, and otherwise the
// host of the page the click is made on. A button or a click listener names no
// URL, so the page it is made on has to answer for the request it may send.
func (c *Crawler) actionHost(action *types.Action, page *browser.BrowserPage) (host string) {
	if host := hostOfURL(c.navigationTarget(action)); host != "" {
		return host
	}
	if page == nil {
		return ""
	}
	// a page with no browser behind it has no URL to read, and asking it is a
	// nil dereference rather than an error
	defer func() { _ = recover() }()
	info, err := page.Info()
	if err != nil {
		return ""
	}
	return hostOfURL(info.URL)
}

// allowsNavigation reports whether the crawl may navigate to the action's
// target under -mdp, and spends a slot from the target host's budget when it
// may. An action that names no target spends nothing.
func (c *Crawler) allowsNavigation(action *types.Action) bool {
	if c.options.MaxDomainPages <= 0 || action == nil {
		return true
	}
	host := hostOfURL(c.navigationTarget(action))
	if host == "" {
		return true
	}
	return c.reserveDomainPage(host)
}

// releaseDomainPage returns a page a queued action reserved for a host it does
// not end up navigating to.
func (c *Crawler) releaseDomainPage(host string) {
	if host == "" {
		return
	}
	pages := &c.domainPages
	if c.options.DomainPages != nil {
		pages = c.options.DomainPages
	}
	if val, ok := pages.Load(strings.ToLower(host)); ok {
		val.(*atomic.Int64).Add(-1)
	}
}

// reconcileDomainPage moves the page the queue charged for an action to the host
// the action actually loads, and reports whether it may still load. The queue
// charges the target it collected; a hidden link loads the live href, which the
// page can rewrite in between, so the charge has to follow the destination that
// is loaded rather than the one that was queued.
func (c *Crawler) reconcileDomainPage(charged, actual string) bool {
	if c.options.MaxDomainPages <= 0 {
		return true
	}
	chargedHost := hostOfURL(charged)
	actualHost := hostOfURL(actual)
	if strings.EqualFold(chargedHost, actualHost) {
		return true
	}
	c.releaseDomainPage(chargedHost)
	if actualHost == "" {
		return true
	}
	return c.reserveDomainPage(actualHost)
}

func (c *Crawler) reserveDomainPage(host string) bool {
	if c.options.MaxDomainPages <= 0 {
		return true
	}
	pages := &c.domainPages
	if c.options.DomainPages != nil {
		pages = c.options.DomainPages
	}
	val, _ := pages.LoadOrStore(strings.ToLower(host), &atomic.Int64{})
	counter := val.(*atomic.Int64)
	limit := int64(c.options.MaxDomainPages)
	// a refusal leaves the count as it was: a refused page is not a page the
	// crawl visited, and a later refund on that host would otherwise leave the
	// count at the cap and keep the host closed
	for {
		current := counter.Load()
		if current >= limit {
			return false
		}
		if counter.CompareAndSwap(current, current+1) {
			return true
		}
	}
}
