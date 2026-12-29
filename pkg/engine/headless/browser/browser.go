package browser

import (
	"bytes"
	"context"
	"encoding/base64"
	stderrors "errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/user"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser/blocker"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser/cookie"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser/stealth"
	"github.com/projectdiscovery/katana/pkg/engine/headless/js"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/projectdiscovery/rod/lib/launcher/flags"
	"github.com/projectdiscovery/rod/lib/proto"
	rodutils "github.com/projectdiscovery/rod/lib/utils"
	"github.com/projectdiscovery/utils/chromeshell"
	"github.com/rs/xid"
)

var lookPath = launcher.LookPath

// Launcher is a high level controller to launch browsers
// and do the execution on them.
type Launcher struct {
	browserPool rod.Pool[BrowserPage]

	opts LauncherOptions

	mu         sync.Mutex
	closeOnce  sync.Once
	closed     bool
	events     sync.WaitGroup
	pages      map[*BrowserPage]struct{}
	eventPages map[*BrowserPage]struct{}
	tempDirs   map[string]struct{}
}

// LauncherOptions contains options for the launcher
type LauncherOptions struct {
	UseInstalledChrome  bool
	ChromiumPath        string
	MaxBrowsers         int
	PageMaxTimeout      time.Duration
	ShowBrowser         bool
	NoSandbox           bool
	NoIncognito         bool
	Proxy               string
	SlowMotion          bool
	Trace               bool
	CookieConsentBypass bool
	BlockResources      []proto.NetworkResourceType
	PageLoadStrategy    string
	ChromeWSUrl         string            // WebSocket URL to connect to existing Chrome
	ChromeWSHeaders     http.Header       // headers sent when connecting to ChromeWSUrl (e.g. Authorization)
	DOMWaitTime         int               // Time in seconds to wait for DOM (used with domcontentloaded strategy)
	UserDataDir         string            // User-provided chrome data directory to preserve sessions
	ChromeUser          *user.User        // optional chrome user to use
	UserArguments       map[string]string // user-supplied Chrome flags via -headless-options
	CustomHeaders       map[string]string
	HostHeaders         utils.HostHeaders
	CookieURL           string
	RootHostname        string

	ScopeValidator  ScopeValidator
	RequestCallback func(*output.Result)
	Interactive     bool
	// TrafficCallback, when set, receives every intercepted exchange,
	// including redirects and failures, before any crawl filtering.
	TrafficCallback func(*output.Result)
}

type ScopeValidator func(string) bool

// NewLauncher returns a new launcher instance
func NewLauncher(opts LauncherOptions) (*Launcher, error) {
	// Default to "heuristic" if not specified
	if opts.PageLoadStrategy == "" {
		opts.PageLoadStrategy = "heuristic"
	}

	if opts.DOMWaitTime <= 0 {
		opts.DOMWaitTime = 5
	}
	if opts.RootHostname == "" && opts.CookieURL != "" {
		if parsed, err := url.Parse(opts.CookieURL); err == nil {
			opts.RootHostname = parsed.Hostname()
		}
	}

	l := &Launcher{
		opts:        opts,
		browserPool: rod.NewPool[BrowserPage](opts.MaxBrowsers),
		pages:       make(map[*BrowserPage]struct{}),
		eventPages:  make(map[*BrowserPage]struct{}),
		tempDirs:    make(map[string]struct{}),
	}

	return l, nil
}

func (l *Launcher) ScopeValidator() ScopeValidator {
	return l.opts.ScopeValidator
}

func (l *Launcher) shouldUseIncognito() bool {
	return !l.opts.NoIncognito
}

func (l *Launcher) shouldSkipHeadlessFlag(flagName string) bool {
	if l.opts.UserDataDir == "" || !l.opts.NoIncognito {
		return false
	}

	switch flagName {
	case "use-mock-keychain", "password-store", "disable-extensions", "enable-automation":
		return true
	default:
		return false
	}
}

func (l *Launcher) shouldPreserveUserDataDir(tempDir string) bool {
	return tempDir != "" && tempDir == l.opts.UserDataDir
}

func (l *Launcher) createChromeLauncher(userDataDir string) (*launcher.Launcher, error) {
	chromeLauncher := launcher.New().
		Leakless(true).
		Set("disable-gpu", "true").
		Set("ignore-certificate-errors", "true").
		Set("disable-crash-reporter", "true").
		Set("disable-notifications", "true").
		Set("hide-scrollbars", "true").
		Set("window-size", fmt.Sprintf("%d,%d", 1080, 1920)).
		Set("mute-audio", "true").
		Delete("use-mock-keychain").
		Delete("disable-ipc-flooding-protection").
		Headless(true)

	if l.shouldUseIncognito() {
		chromeLauncher = chromeLauncher.Set("incognito", "true")
	}

	for _, flag := range headlessFlags {
		splitted := strings.TrimPrefix(flag, "--")
		values := strings.Split(splitted, "=")
		flagName := values[0]
		if l.shouldSkipHeadlessFlag(flagName) {
			continue
		}
		if len(values) == 2 {
			chromeLauncher = chromeLauncher.Set(flags.Flag(values[0]), strings.Split(values[1], ",")...)
		} else {
			chromeLauncher = chromeLauncher.Set(flags.Flag(splitted), "true")
		}
	}

	if l.opts.Proxy != "" {
		// Chrome ignores userinfo in --proxy-server and the flag would expose
		// the credentials in the browser's command line; proxy authentication
		// is answered through the browser-level Fetch auth challenge.
		chromeLauncher = chromeLauncher.Proxy(utils.StripProxyUserinfo(l.opts.Proxy))
		// Chrome bypasses the proxy for localhost/127.0.0.0/8/[::1]/link-local
		// unless that implicit rule is subtracted. Same token as hybrid.
		chromeLauncher = chromeLauncher.Set("proxy-bypass-list", "<-loopback>")
	}

	if l.opts.NoSandbox {
		chromeLauncher = chromeLauncher.NoSandbox(true)
	}

	if l.opts.ShowBrowser {
		chromeLauncher = chromeLauncher.Headless(false)
	}

	if l.opts.UseInstalledChrome {
		if l.opts.ChromiumPath != "" {
			chromeLauncher = chromeLauncher.Bin(l.opts.ChromiumPath)
		} else {
			if chromePath, hasChrome := lookPath(); hasChrome {
				chromeLauncher = chromeLauncher.Bin(chromePath)
			} else {
				return nil, errors.New("the chrome browser is not installed")
			}
		}
	} else if l.opts.ChromiumPath != "" {
		chromeLauncher = chromeLauncher.Bin(l.opts.ChromiumPath)
	} else if !l.opts.ShowBrowser && chromeshell.Supported() && utils.ParseProxyCredentials(l.opts.Proxy) == nil {
		// Prefer chrome-headless-shell on linux/amd64 for headless crawls;
		// skip when headed since the shell binary cannot show a UI. The shell
		// never raises a Fetch proxy-auth challenge, so a credentialed proxy
		// needs a full chrome binary.
		if shellPath, err := chromeshell.Ensure(); err == nil {
			chromeLauncher = chromeLauncher.Bin(shellPath)
		}
	}

	if userDataDir != "" {
		chromeLauncher = chromeLauncher.UserDataDir(userDataDir)
	}

	for k, v := range l.opts.UserArguments {
		chromeLauncher = chromeLauncher.Set(flags.Flag(k), v)
	}

	return chromeLauncher, nil
}

func (l *Launcher) launchBrowserWithDataDir(userDataDir string) (*rod.Browser, *launcher.Launcher, error) {
	var launcherURL string
	var chromeLauncher *launcher.Launcher

	// If ChromeWSUrl is provided, connect to existing Chrome instead of launching new one
	if l.opts.ChromeWSUrl != "" {
		launcherURL = l.opts.ChromeWSUrl
	} else {
		// Launch a new Chrome instance
		var err error
		chromeLauncher, err = l.createChromeLauncher(userDataDir)
		if err != nil {
			return nil, nil, err
		}

		launcherURL, err = chromeLauncher.Launch()
		if err != nil {
			return nil, nil, err
		}
	}

	var browser *rod.Browser
	if l.opts.ChromeWSUrl != "" && len(l.opts.ChromeWSHeaders) > 0 {
		var err error
		browser, err = connectWithHeaders(context.Background(), l.opts.ChromeWSUrl, l.opts.ChromeWSHeaders)
		if err != nil {
			return nil, nil, err
		}
	} else {
		browser = rod.New().ControlURL(launcherURL)
	}
	if l.opts.Trace {
		// rod traces to stdout by default, which would mix into the crawl results
		browser = browser.Trace(true).Logger(log.New(os.Stderr, "[rod] ", log.LstdFlags))
	}

	if l.opts.SlowMotion {
		browser = browser.SlowMotion(1 * time.Second)
	}
	if browserErr := browser.Connect(); browserErr != nil {
		if chromeLauncher != nil {
			chromeLauncher.Kill()
		}
		return nil, nil, browserErr
	}

	// Proxy credentials in -proxy are answered to proxy auth challenges at
	// browser level; page-level interception never sees them.
	if err := common.StartProxyAuth(browser, utils.ParseProxyCredentials(l.opts.Proxy)); err != nil {
		if chromeLauncher != nil {
			chromeLauncher.Kill()
		}
		return nil, nil, errors.Wrap(err, "could not enable proxy auth")
	}

	// A credentialed proxy set through the launcher flag alone never raises a
	// Fetch auth challenge the browser-level handler can answer: pages in the
	// default browser context fail the proxy CONNECT with
	// ERR_PROXY_AUTH_UNSUPPORTED instead. Pages created in a browser context
	// whose proxy comes from Target.createBrowserContext do get the challenge,
	// which StartProxyAuth answers. The context is created only for
	// credentialed proxies so plain proxies and user-data-dir profiles keep
	// the default context.
	if utils.ParseProxyCredentials(l.opts.Proxy) != nil {
		res, err := proto.TargetCreateBrowserContext{
			ProxyServer:     utils.StripProxyUserinfo(l.opts.Proxy),
			ProxyBypassList: "<-loopback>",
		}.Call(browser)
		if err != nil {
			if chromeLauncher != nil {
				chromeLauncher.Kill()
			}
			return nil, nil, errors.Wrap(err, "could not create proxy browser context")
		}
		contextual := *browser
		contextual.BrowserContextID = res.BrowserContextID
		browser = &contextual
	}

	return browser, chromeLauncher, nil
}

// Close closes the launcher
func (l *Launcher) Close() {
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		allPages := make([]*BrowserPage, 0, len(l.pages))
		for p := range l.pages {
			allPages = append(allPages, p)
		}
		eventPages := make([]*BrowserPage, 0, len(l.eventPages))
		for p := range l.eventPages {
			eventPages = append(eventPages, p)
		}
		l.mu.Unlock()

		for _, b := range eventPages {
			if b.cancel != nil {
				b.cancel()
			}
		}

		for _, b := range allPages {
			if b.cancel != nil {
				b.cancel()
			}
			b.CloseBrowserPage()
		}

		l.browserPool.Cleanup(func(b *BrowserPage) {
			if b.cancel != nil {
				b.cancel()
			}
			b.CloseBrowserPage()
		})
		l.mu.Lock()
		close(l.browserPool)
		l.mu.Unlock()

		l.mu.Lock()
		dirs := make([]string, 0, len(l.tempDirs))
		for d := range l.tempDirs {
			dirs = append(dirs, d)
		}
		l.mu.Unlock()

		for _, d := range dirs {
			if !l.shouldPreserveUserDataDir(d) {
				removeDirWithRetry(d, 3*time.Second)
			}
		}
	})
}

// WaitEvents waits for page event goroutines started by this launcher to exit.
// Call it after Close from outside any page event callback so callbacks that
// invoke Close do not wait on themselves.
func (l *Launcher) WaitEvents() {
	l.events.Wait()
}

func (l *Launcher) putPool(b *BrowserPage) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.browserPool.Put(b)
}

// BrowserPage is a combination of a browser and a page
type BrowserPage struct {
	*rod.Page
	pageMu         sync.RWMutex
	closeOnce      sync.Once
	events         sync.WaitGroup
	ordered        orderedRunner
	Browser        *rod.Browser
	cancel         context.CancelFunc
	userDataDir    string
	chromeLauncher *launcher.Launcher

	launcher     *Launcher
	extraHeaders map[string]string // non-cookie -H values; injected per in-scope request
}

// SetPage stores the page the crawler is using. The dialog goroutine reads it
// through CurrentPage, so the swap with page.Context is not a data race and
// the callbacks still observe the crawl context.
func (b *BrowserPage) SetPage(p *rod.Page) {
	b.pageMu.Lock()
	b.Page = p
	b.pageMu.Unlock()
}

// CurrentPage returns the page stored by the crawler.
func (b *BrowserPage) CurrentPage() *rod.Page {
	b.pageMu.RLock()
	defer b.pageMu.RUnlock()
	return b.Page
}

// WaitOptions controls how WaitPageLoadHeurisitics determines navigation completion.
// All durations are conservative defaults and can be tuned later via package-level variables
// or future setter methods (kept simple here to avoid breaking public API).
type WaitOptions struct {
	URLPollInterval time.Duration // interval between successive URL polls
	URLPollTimeout  time.Duration // how long to keep polling before giving up on URL change
	PostChangeWait  time.Duration // small grace period after URL change for late requests
	IdleWait        time.Duration // network-idle window when no URL change happened
	DOMStableWait   time.Duration // DOM-stable window (used after idle)
	MaxTimeout      time.Duration // absolute upper bound for all waiting
}

// defaultWaitOptions are derived from empirical measurements on modern SPA pages.
var defaultWaitOptions = WaitOptions{
	URLPollInterval: 100 * time.Millisecond,
	URLPollTimeout:  2 * time.Second,
	PostChangeWait:  300 * time.Millisecond,
	IdleWait:        1 * time.Second,
	DOMStableWait:   1 * time.Second,
	MaxTimeout:      15 * time.Second,
}

// waitTimeout returns the launcher's configured PageMaxTimeout when positive,
// falling back to the provided default otherwise.
func (b *BrowserPage) waitTimeout(fallback time.Duration) time.Duration {
	if b != nil && b.launcher != nil && b.launcher.opts.PageMaxTimeout > 0 {
		return b.launcher.opts.PageMaxTimeout
	}
	return fallback
}

// WaitPageLoadHeurisitics waits for the page to load using multiple heuristics.
// Strategy order:
//  1. Wait for initial load event (covers classic navigation & first paint).
//  2. Poll for a URL change – the strongest signal on SPAs with client-side routing.
//  3. If URL changes, wait a short grace period + network-idle window.
//  4. If URL doesn't change, fall back to network-idle + DOM-stable windows.
//
// This keeps fast pages fast while still succeeding on noisy, long-running SPAs.
func (b *BrowserPage) WaitPageLoadHeurisitics() error {
	// Respect the page load strategy from launcher options
	strategy := b.launcher.opts.PageLoadStrategy

	switch strategy {
	case "none":
		// Don't wait at all, return immediately
		return nil

	case "load":
		// Just wait for the load event
		chained := b.Timeout(b.waitTimeout(15 * time.Second))
		return chained.WaitLoad()

	case "domcontentloaded":
		// WaitLoad checks document.readyState via JS, so it's safe to call
		// after Navigate() has already started (no race with missed events).
		chained := b.Timeout(b.waitTimeout(15 * time.Second))
		_ = chained.WaitLoad()
		if b.launcher.opts.DOMWaitTime > 0 {
			time.Sleep(time.Duration(b.launcher.opts.DOMWaitTime) * time.Second)
		}
		return nil

	case "networkidle":
		// Wait for network activity to stop
		chained := b.Timeout(b.waitTimeout(15 * time.Second))
		_ = chained.WaitLoad()
		_ = chained.WaitIdle(2 * time.Second)
		return nil

	case "heuristic":
		fallthrough
	default:
		// Use the original heuristic approach
		opts := defaultWaitOptions
		opts.MaxTimeout = b.waitTimeout(opts.MaxTimeout)

		chained := b.Timeout(opts.MaxTimeout)

		// 1. Wait for the basic load event (DOMContentLoaded / load).
		_ = chained.WaitLoad()

		// 2. Capture the current URL so we can detect route changes.
		urlVal, _ := chained.Eval("() => window.location.href")
		startURL := ""
		if urlVal != nil {
			startURL = urlVal.Value.Str()
		}

		// 3. Poll for a different URL for up to URLPollTimeout, while the
		// page's own quiet window is watched at the same time. A click that
		// navigates nothing - the common case in a crawl, where most elements
		// are tried before one moves the page - used to spend the whole poll
		// and then the idle and stability windows again, which is the largest
		// single cost of a headless crawl and of this test suite.
		// The wait can outlive this call when the URL changes, and crawlFn
		// hands the page back to the pool as soon as it returns, so the wait
		// runs on a page of its own that the deferred stop cancels instead of
		// reading b.Page. The result travels on a buffered channel: the wait
		// ends within 2*DOMStableWait, so a reader that comes after the poll
		// costs nothing, and one that never comes does not hold the goroutine.
		quiet, stop := b.WithCancel()
		defer stop()
		settled := make(chan error, 1)
		go func() {
			settled <- waitNewStable(quiet, opts.DOMStableWait)
		}()

		urlChanged := false
		if startURL != "" {
			pollCount := int(opts.URLPollTimeout / opts.URLPollInterval)
			for i := 0; i < pollCount; i++ {
				time.Sleep(opts.URLPollInterval)
				cur, err := chained.Eval("() => window.location.href")
				if err == nil && cur != nil && cur.Value.Str() != startURL {
					urlChanged = true
					break
				}
			}
		}

		if urlChanged {
			// 4a. URL changed – short grace period then network idle & done.
			_ = chained.WaitIdle(opts.PostChangeWait)
			return nil
		}

		// 4b. The URL did not change: the page is settled once its quiet
		// window passed, which the wait above has been watching all along.
		// The window may have passed before the poll ended, and the page may
		// have moved since, so the quiet is confirmed over a shorter window
		// before the wait is cut short.
		// A nil error is a page that went quiet, not merely one that finished
		// loading: the load wait returns at once on a page that already
		// loaded, and the DOM wait is what reports a page that never settled.
		if err := <-settled; err == nil {
			if err := waitNewStable(quiet, opts.DOMStableWait/2); err == nil {
				return nil
			}
		}

		// the page was still moving when the poll ended, so its quiet window
		// is waited for here
		_ = fallbackIdleWait(chained, opts.IdleWait)
		_ = fallbackStableWait(quiet, opts.DOMStableWait)

		return nil
	}
}

// WaitPageLoadHeuristicsFallback provides the enhanced timeouts for complex navigation
func (b *BrowserPage) WaitPageLoadHeuristicsFallback() error {
	chainedTimeout := b.Timeout(b.waitTimeout(20 * time.Second))

	_ = chainedTimeout.WaitLoad()
	_ = chainedTimeout.WaitIdle(4 * time.Second)
	_ = b.WaitNewStable(2 * time.Second)

	return nil
}

// fallbackIdleWait and fallbackStableWait are the two waits a page that never
// settled goes through, in that order. They are variables so a test can record
// that they ran and in which order: the two of them together take longer than
// the quiet page does, so elapsed time alone cannot tell a page that took the
// fallback from one that took the early return.
var (
	fallbackIdleWait   = func(page *rod.Page, d time.Duration) error { return page.WaitIdle(d) }
	fallbackStableWait = func(page *rod.Page, d time.Duration) error { return waitNewStable(page, d) }
)

// WaitStable waits until the page is stable for d duration.
func (p *BrowserPage) WaitNewStable(d time.Duration) error {
	return waitNewStable(p.Page, d)
}

// waitNewStable waits on page until it is quiet for d. A nil result means the
// page went quiet, which the load wait alone cannot tell: it returns at once on
// a page that already loaded, so a DOM that never settled would otherwise read
// as a quiet page.
func waitNewStable(page *rod.Page, d time.Duration) error {
	// Enforce an upper-bound on how long we will wait for the page to become
	// stable. We simply reuse the heuristic window (d) and give the combined
	// operation 2× that duration. This guarantees that callers will be
	// released after a finite time instead of blocking forever when a page
	// keeps a long-lived connection open (analytics beacons, WebSockets, etc.).

	chained := page.Timeout(2 * d)

	var loadErr, domErr error
	// the request-idle wait is best effort: a page with a beacon or a live
	// connection never reaches it, and that must not report a page whose DOM
	// did go quiet as an unsettled one
	rodutils.All(func() {
		loadErr = chained.WaitLoad()
	}, func() {
		chained.WaitRequestIdle(d, nil, []string{}, nil)()
	}, func() {
		domErr = chained.WaitDOMStable(d, 0)
	})()

	return stderrors.Join(loadErr, domErr)
}

func (l *Launcher) createBrowserPageFunc() (*BrowserPage, error) {
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed {
		return nil, errors.New("launcher closed")
	}

	// When using ChromeWSUrl, we don't need temp directories
	// since we're connecting to an existing browser
	var tempDir string
	shouldCleanupTempDir := false

	if l.opts.ChromeWSUrl == "" {
		if l.opts.UserDataDir != "" {
			// Use user-provided data directory (preserve sessions/cookies)
			tempDir = l.opts.UserDataDir
			shouldCleanupTempDir = false
		} else if l.opts.ChromeUser != nil {
			var err error
			tempDir, err = os.MkdirTemp(l.opts.ChromeUser.HomeDir, "chrome-data-*")
			if err != nil {
				return nil, errors.Wrap(err, "could not create temporary chrome data directory")
			}

			uid, err := strconv.Atoi(l.opts.ChromeUser.Uid)
			if err != nil {
				_ = os.RemoveAll(tempDir)
				return nil, errors.Wrap(err, "invalid user ID")
			}
			gid, err := strconv.Atoi(l.opts.ChromeUser.Gid)
			if err != nil {
				_ = os.RemoveAll(tempDir)
				return nil, errors.Wrap(err, "invalid group ID")
			}
			if err := os.Chown(tempDir, uid, gid); err != nil {
				_ = os.RemoveAll(tempDir)
				return nil, errors.Wrap(err, "could not change ownership of chrome data directory")
			}
			shouldCleanupTempDir = true
		} else {
			var err error
			tempDir, err = os.MkdirTemp("", "katana-chrome-data-*")
			if err != nil {
				return nil, errors.Wrap(err, "could not create temporary chrome data directory")
			}
			shouldCleanupTempDir = true
		}
		if shouldCleanupTempDir {
			l.mu.Lock()
			l.tempDirs[tempDir] = struct{}{}
			l.mu.Unlock()
		}
	}

	browser, chromeLauncher, err := l.launchBrowserWithDataDir(tempDir)
	if err != nil {
		if shouldCleanupTempDir {
			removeDirWithRetry(tempDir, 3*time.Second)
			l.mu.Lock()
			delete(l.tempDirs, tempDir)
			l.mu.Unlock()
		}
		return nil, err
	}

	page, err := browser.Page(proto.TargetCreateTarget{})
	if err != nil {
		return nil, errors.Wrap(err, "could not create new page")
	}

	successfulPageCreation := false
	var cancelPage context.CancelFunc
	defer func() {
		if !successfulPageCreation {
			if cancelPage != nil {
				cancelPage()
			}
			_ = page.Close()
			if l.opts.ChromeWSUrl == "" {
				_ = browser.Close()
				if chromeLauncher != nil {
					chromeLauncher.Kill()
				}
			}
			if shouldCleanupTempDir {
				removeDirWithRetry(tempDir, 3*time.Second)
				l.mu.Lock()
				delete(l.tempDirs, tempDir)
				l.mu.Unlock()
			}
		}
	}()

	page = page.Sleeper(func() rodutils.Sleeper {
		return backoffCountSleeper(100*time.Millisecond, 1*time.Second, 3, func(d time.Duration) time.Duration {
			return d * 1
		})
	})
	ctx := page.GetContext()
	cancelCtx, cancel := context.WithCancel(ctx)
	page = page.Context(cancelCtx)
	cancelPage = cancel

	browserPage := &BrowserPage{
		Page:           page,
		Browser:        browser,
		launcher:       l,
		cancel:         cancel,
		userDataDir:    tempDir,
		chromeLauncher: chromeLauncher,
	}
	extra, err := applyBrowserHeaders(page, l.opts.CustomHeaders, l.opts.CookieURL)
	if err != nil {
		return nil, errors.Wrap(err, "could not apply browser headers and cookies")
	}
	browserPage.extraHeaders = extra
	if err := browserPage.handlePageDialogBoxes(); err != nil {
		return nil, err
	}

	// Add stealth evasion JS
	_, err = page.EvalOnNewDocument(stealth.JS)
	if err != nil {
		return nil, errors.Wrap(err, "could not initialize stealth")
	}
	err = js.InitJavascriptEnvWithHooks(page, l.opts.Interactive)
	if err != nil {
		return nil, errors.Wrap(err, "could not initialize javascript env")
	}

	// Success - cancel any deferred cleanup
	successfulPageCreation = true
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		browserPage.CloseBrowserPage()
		return nil, errors.New("launcher closed")
	}
	l.pages[browserPage] = struct{}{}
	l.mu.Unlock()
	return browserPage, nil
}

// GetPageFromPool returns a page from the pool
func (l *Launcher) GetPageFromPool() (*BrowserPage, error) {
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed {
		return nil, errors.New("launcher closed")
	}
	browserPage, err := l.browserPool.Get(l.createBrowserPageFunc)
	if err != nil {
		// Pool.Get takes the slot before create runs. A failed launch must
		// put it back, or the next caller blocks until the pool is closed.
		l.putPool(nil)
		return nil, err
	}
	// TODO: should we check if the browser is alive because sometimes it
	// might die?
	return browserPage, nil
}

// AdoptPopup prepares a browser-created tab for the same response capture and
// interactive helpers used by a pooled page. Call it as soon as the target is
// discovered (even while still about:blank) so Fetch interception is enabled
// before the popup's first navigation races ahead. The caller owns and closes it.
func (l *Launcher) AdoptPopup(page *rod.Page, browser *rod.Browser) (*BrowserPage, error) {
	cancelCtx, cancel := context.WithCancel(page.GetContext())
	page = page.Context(cancelCtx)
	popup := &BrowserPage{Page: page, Browser: browser, launcher: l, cancel: cancel}
	adopted := false
	defer func() {
		if !adopted {
			cancel()
		}
	}()
	extra, err := applyBrowserHeaders(page, l.opts.CustomHeaders, l.opts.CookieURL)
	if err != nil {
		return nil, err
	}
	popup.extraHeaders = extra
	if err := popup.handlePageDialogBoxes(); err != nil {
		return nil, err
	}
	if _, err := page.EvalOnNewDocument(stealth.JS); err != nil {
		return nil, err
	}
	if err := js.InitJavascriptEnvWithHooks(page, l.opts.Interactive); err != nil {
		return nil, err
	}
	adopted = true
	return popup, nil
}

// backoffCountSleeper returns a sleeper that uses backoff strategy but stops after max attempts.
// It combines the functionality of BackoffSleeper and CountSleeper.
func backoffCountSleeper(initInterval, maxInterval time.Duration, maxAttempts int, algorithm func(time.Duration) time.Duration) rodutils.Sleeper {
	backoff := rodutils.BackoffSleeper(initInterval, maxInterval, algorithm)
	count := rodutils.CountSleeper(maxAttempts)

	return rodutils.EachSleepers(backoff, count)
}

func (b *BrowserPage) handlePageDialogBoxes() error {
	sessionPage := b.CurrentPage()
	patterns := []*proto.FetchRequestPattern{{
		URLPattern:   "*",
		RequestStage: proto.FetchRequestStageResponse,
	}}
	// Pausing at the request stage costs a CDP round trip per request, so only
	// do it when there are custom headers to attach.
	if len(b.extraHeaders) > 0 || len(b.launcher.opts.HostHeaders) > 0 {
		patterns = append(patterns, &proto.FetchRequestPattern{
			URLPattern:   "*",
			RequestStage: proto.FetchRequestStageRequest,
		})
	}
	patterns = append(patterns, blocker.Patterns(b.launcher.opts.BlockResources)...)
	patterns = append(patterns, blocker.NavigationPattern())
	err := proto.FetchEnable{Patterns: patterns}.Call(sessionPage)
	if err != nil {
		return errors.Wrap(err, "could not enable fetch domain")
	}

	wait := sessionPage.EachEvent(
		func(e *proto.PageJavascriptDialogOpening) {
			_ = proto.PageHandleJavaScriptDialog{
				Accept:     true,
				PromptText: xid.New().String(),
			}.Call(b.CurrentPage())
		},

		func(e *proto.FetchRequestPaused) {
			page := b.CurrentPage()
			if b.launcher.opts.CookieConsentBypass {
				// Check if request should be blocked by cookie consent rules
				var originStr string
				if origin, ok := e.Request.Headers["Origin"]; ok {
					originStr = origin.Str()
				}
				if cookie.ShouldBlockRequest(e.Request.URL, e.ResourceType, originStr) {
					_ = proto.FetchFailRequest{
						RequestID:   e.RequestID,
						ErrorReason: proto.NetworkErrorReasonBlockedByClient,
					}.Call(page)
					return
				}
			}

			if isFetchRequestStage(e) && blocker.IsOutOfScopeNavigation(page, e, b.launcher.opts.CookieURL, b.launcher.opts.ScopeValidator) {
				if err := blocker.Fail(page, e); err != nil {
					slog.Warn("fetchFailRequest failed", "error", err)
				}
				return
			}

			if isFetchRequestStage(e) && slices.Contains(b.launcher.opts.BlockResources, e.ResourceType) {
				if err := blocker.Fail(page, e); err != nil {
					slog.Warn("fetchFailRequest failed", "error", err)
				}
				return
			}

			// Request stage: attach scoped custom headers before the request leaves.
			if isFetchRequestStage(e) {
				if err := b.continueWithScopedHeaders(page, e); err != nil {
					slog.Warn("fetchContinueRequest failed", "error", err)
				}
				return
			}

			if e.ResponseStatusCode == nil || e.ResponseErrorReason != "" || (*e.ResponseStatusCode >= 301 && *e.ResponseStatusCode <= 308) {
				if err := fetchContinueRequest(page, e); err != nil {
					slog.Warn("fetchContinueRequest failed", "error", err)
				}
				b.runOrdered(func() func() {
					return func() { b.observeWithoutBody(e) }
				})
				return
			}
			// Fetching a body can wait on the browser for a long time (a
			// response replaced by a new navigation, an endless stream), so it
			// runs off the event loop: later paused requests are not held up,
			// and the callbacks still run one at a time in pause order.
			b.runOrdered(func() func() {
				body, err := fetchGetResponseBody(page.Timeout(b.waitTimeout(15*time.Second)), e)
				if err != nil {
					// Continue the request even if we can't get the body
					if err := fetchContinueRequest(page, e); err != nil {
						slog.Warn("fetchContinueRequest failed", "error", err)
					}
					return func() { b.observeWithoutBody(e) }
				}
				if err := fetchContinueRequest(page, e); err != nil {
					slog.Warn("fetchContinueRequest failed", "error", err)
				}
				return func() { b.reportBody(e, body) }
			})
		},
	)
	b.events.Add(1)
	if b.launcher != nil {
		b.launcher.mu.Lock()
		if b.launcher.closed {
			b.launcher.mu.Unlock()
			b.events.Done()
			return errors.New("launcher closed")
		}
		if b.launcher.eventPages == nil {
			b.launcher.eventPages = make(map[*BrowserPage]struct{})
		}
		b.launcher.eventPages[b] = struct{}{}
		b.launcher.events.Add(1)
		b.launcher.mu.Unlock()
	}
	go func() {
		defer func() {
			b.events.Done()
			if b.launcher != nil {
				b.launcher.mu.Lock()
				delete(b.launcher.eventPages, b)
				b.launcher.mu.Unlock()
				b.launcher.events.Done()
			}
		}()
		runEventLoop(wait)
	}()
	return nil
}

var eventLoopEntry atomic.Uintptr

//go:noinline
func runEventLoop(wait func()) {
	if eventLoopEntry.Load() == 0 {
		var pcs [1]uintptr
		if n := runtime.Callers(1, pcs[:]); n > 0 {
			frame, _ := runtime.CallersFrames(pcs[:n]).Next()
			if frame.Entry != 0 {
				eventLoopEntry.Store(frame.Entry)
			}
		}
	}
	wait()
}

// InCallback reports whether the current goroutine is executing inside a page
// event listener started by this package.
func InCallback() bool {
	target := eventLoopEntry.Load()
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

// continueWithScopedHeaders resumes a request-stage pause, attaching
// non-cookie -H headers only to in-scope requests (see
// shouldAttachExtraHeaders) and the -host-header values, cookies included,
// to every request for their host, in scope or not.
func (b *BrowserPage) continueWithScopedHeaders(page *rod.Page, e *proto.FetchRequestPaused) error {
	headers := b.extraHeaders
	if !shouldAttachExtraHeaders(e.Request.URL, b.launcher.opts.ScopeValidator, b.launcher.opts.CookieURL) {
		headers = nil
	}
	headers = utils.WithHostHeaders(headers, b.launcher.opts.HostHeaders.For(e.Request.URL), networkHeadersToMap(e.Request.Headers))
	if len(headers) == 0 {
		return fetchContinueRequest(page, e)
	}
	err := proto.FetchContinueRequest{
		RequestID: e.RequestID,
		Headers:   mergeRequestHeaders(e.Request.Headers, headers),
	}.Call(page)
	if err == nil {
		return nil
	}
	// Chrome refuses some overrides, such as Host. A request left paused would
	// stall the navigation until it times out, so retry without the Host
	// override, then as the page built it.
	extra := make(map[string]string, len(headers))
	for name, value := range headers {
		if !strings.EqualFold(name, "Host") {
			extra[name] = value
		}
	}
	if len(extra) != len(headers) && len(extra) > 0 {
		slog.Warn("could not add custom headers, retrying without the Host header", "url", e.Request.URL, "error", err)
		if err := (proto.FetchContinueRequest{
			RequestID: e.RequestID,
			Headers:   mergeRequestHeaders(e.Request.Headers, extra),
		}).Call(page); err == nil {
			return nil
		}
	} else {
		slog.Warn("could not add custom headers, retrying without custom headers", "url", e.Request.URL, "error", err)
	}
	return fetchContinueRequest(page, e)
}

// newNavigationResponse builds the response handed to callbacks, carrying the
// seed hostname the parser uses to tell an application host from a CDN.
func (b *BrowserPage) newNavigationResponse(httpresp *http.Response, body []byte, doc *goquery.Document) *navigation.Response {
	rawBytesResponse, _ := httputil.DumpResponse(httpresp, true)
	return &navigation.Response{
		Body:          string(body),
		StatusCode:    httpresp.StatusCode,
		Headers:       utils.FlattenHeaders(httpresp.Header),
		Raw:           string(rawBytesResponse),
		ContentLength: httpresp.ContentLength,
		Resp:          httpresp,
		Reader:        doc,
		RootHostname:  b.launcher.opts.RootHostname,
	}
}

// runOrdered runs prepare on its own goroutine, then the function it returns
// in pause order, one at a time (see orderedRunner). The goroutine counts
// toward WaitEvents.
func (b *BrowserPage) runOrdered(prepare func() func()) {
	b.events.Add(1)
	if b.launcher != nil {
		b.launcher.events.Add(1)
	}
	b.ordered.submit(prepare, runEventLoop, func() {
		b.events.Done()
		if b.launcher != nil {
			b.launcher.events.Done()
		}
	})
}

// reportBody hands a response whose body was captured to the callbacks.
func (b *BrowserPage) reportBody(e *proto.FetchRequestPaused, body []byte) {
	httpreq, err := netHTTPRequestFromProto(e.Request)
	if err != nil {
		return
	}

	rawBytesRequest, _ := httputil.DumpRequestOut(httpreq, true)

	req := navigation.Request{
		Method:  httpreq.Method,
		URL:     httpreq.URL.String(),
		Body:    e.Request.PostData,
		Headers: utils.FlattenHeaders(httpreq.Header),
		Raw:     string(rawBytesRequest),
	}

	httpresp := netHTTPResponseFromProto(e, body)
	httpresp.Request = httpreq

	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(body))
	if err != nil {
		slog.Warn("could not parse response body", "error", err)
	}
	resp := b.newNavigationResponse(httpresp, body, doc)
	result := &output.Result{
		Timestamp: time.Now(),
		Request:   &req,
		Response:  resp,
	}
	if b.launcher.opts.TrafficCallback != nil {
		b.launcher.opts.TrafficCallback(result)
	}
	if b.launcher.opts.RequestCallback != nil {
		b.launcher.opts.RequestCallback(result)
	}
}

// observeWithoutBody reports an exchange whose body is not read (redirects,
// failures) to the traffic callback.
func (b *BrowserPage) observeWithoutBody(e *proto.FetchRequestPaused) {
	callback := b.launcher.opts.TrafficCallback
	if callback == nil {
		return
	}
	httpreq, err := netHTTPRequestFromProto(e.Request)
	if err != nil {
		return
	}
	httpresp := netHTTPResponseFromProto(e, nil)
	httpresp.Request = httpreq
	callback(&output.Result{
		Timestamp: time.Now(),
		Request: &navigation.Request{
			Method:  httpreq.Method,
			URL:     httpreq.URL.String(),
			Body:    e.Request.PostData,
			Headers: utils.FlattenHeaders(httpreq.Header),
		},
		Response: &navigation.Response{
			StatusCode:   httpresp.StatusCode,
			Headers:      utils.FlattenHeaders(httpresp.Header),
			Resp:         httpresp,
			RootHostname: b.launcher.opts.RootHostname,
		},
	})
}

func fetchContinueRequest(page *rod.Page, e *proto.FetchRequestPaused) error {
	return proto.FetchContinueRequest{
		RequestID: e.RequestID,
	}.Call(page)
}

// fetchGetResponseBody get request body.
func fetchGetResponseBody(page *rod.Page, e *proto.FetchRequestPaused) ([]byte, error) {
	m := proto.FetchGetResponseBody{
		RequestID: e.RequestID,
	}
	r, err := m.Call(page)
	if err != nil {
		return nil, err
	}

	if !r.Base64Encoded {
		return []byte(r.Body), nil
	}

	bs, err := base64.StdEncoding.DecodeString(r.Body)
	if err != nil {
		return nil, err
	}
	return bs, nil
}

func netHTTPRequestFromProto(e *proto.NetworkRequest) (*http.Request, error) {
	req, err := http.NewRequest(e.Method, e.URL, nil)
	if err != nil {
		return nil, errors.Wrap(err, "could not create new request")
	}
	for k, v := range e.Headers {
		req.Header.Set(k, v.Str())
	}
	if e.PostData != "" {
		req.Body = io.NopCloser(strings.NewReader(e.PostData))
		req.ContentLength = int64(len(e.PostData))
	}
	return req, nil
}

func netHTTPResponseFromProto(e *proto.FetchRequestPaused, body []byte) *http.Response {
	statusCode := 0 // failed requests have no status
	if e.ResponseStatusCode != nil {
		statusCode = *e.ResponseStatusCode
	}
	httpresp := &http.Response{
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		StatusCode:    statusCode,
		Status:        e.ResponseStatusText,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	for _, header := range e.ResponseHeaders {
		if header == nil {
			continue
		}
		httpresp.Header.Add(header.Name, header.Value)
	}
	return httpresp
}

func (l *Launcher) PutBrowserToPool(browser *BrowserPage) {
	// Discard pages that hit a deadline or were cancelled to avoid immediately
	// returning a poisoned page that will fail every subsequent call.
	if cerr := browser.Page.GetContext().Err(); cerr != nil {
		l.discardBrowserPage(browser)
		return
	}
	// If the browser is not connected, close it
	if !isBrowserConnected(browser.Browser) {
		l.discardBrowserPage(browser)
		return
	}

	targets, err := proto.TargetGetTargets{}.Call(browser.Browser)
	if err != nil {
		l.discardBrowserPage(browser)
		return
	}

	for _, id := range strayPageIDs(targets.TargetInfos, browser.TargetID, l.opts.ChromeWSUrl != "") {
		_, _ = proto.TargetCloseTarget{TargetID: id}.Call(browser.Browser)
	}
	// A backgrounded page never repaints, which stalls rod's repaint waits.
	// With an external browser the user's tabs or a noopener popup can still
	// be in front after cleanup.
	_ = proto.PageBringToFront{}.Call(browser.Page)
	l.putPool(browser)
}

// strayPageIDs returns the pages to close before reusing ownPage. An
// external browser (ChromeWSUrl) also holds the user's tabs, so there only
// pages ownPage opened, directly or transitively, are stray.
func strayPageIDs(targets []*proto.TargetTargetInfo, ownPage proto.TargetTargetID, external bool) []proto.TargetTargetID {
	opened := map[proto.TargetTargetID]bool{ownPage: true}
	for grew := external; grew; {
		grew = false
		for _, target := range targets {
			if !opened[target.TargetID] && opened[target.OpenerID] {
				opened[target.TargetID] = true
				grew = true
			}
		}
	}

	var stray []proto.TargetTargetID
	for _, target := range targets {
		if target.Type != proto.TargetTargetInfoTypePage || target.TargetID == ownPage {
			continue
		}
		if !external || opened[target.TargetID] {
			stray = append(stray, target.TargetID)
		}
	}
	return stray
}

// discardBrowserPage removes an unusable page and replenishes the pool with
// an empty slot so the next GetPageFromPool call can create a replacement.
func (l *Launcher) discardBrowserPage(browser *BrowserPage) {
	if browser.cancel != nil {
		browser.cancel()
	}
	browser.CloseBrowserPage()
	l.putPool(nil)
}

func isBrowserConnected(browser *rod.Browser) bool {
	getVersionResult, err := proto.BrowserGetVersion{}.Call(browser)
	if err != nil {
		return false
	}
	if getVersionResult == nil || getVersionResult.Product == "" {
		return false
	}
	return true
}

// WaitEvents waits for event goroutines started on this page to exit.
func (b *BrowserPage) WaitEvents() {
	if b == nil {
		return
	}
	b.events.Wait()
}

func (b *BrowserPage) CloseBrowserPage() {
	if b == nil {
		return
	}
	b.closeOnce.Do(func() {
		if b.cancel != nil {
			b.cancel()
		}
		if b.Page != nil {
			_ = b.Close() // Close the page/tab
		}

		// Only close the browser if we launched it ourselves (not connecting via ChromeWSUrl)
		// If ChromeWSUrl was used, we should leave the browser running
		if b.launcher != nil && b.launcher.opts.ChromeWSUrl == "" && b.Browser != nil {
			_ = b.Browser.Close()
			if b.chromeLauncher != nil {
				b.chromeLauncher.Kill()
			}
		} else if b.Browser != nil && b.Browser.BrowserContextID != "" {
			// A remote browser stays up, but the proxy browser context this page
			// used belongs to the crawl and must not accumulate on it. With a
			// BrowserContextID set, rod's Close disposes only the context.
			_ = b.Browser.Close()
		}

		if b.launcher != nil {
			b.launcher.mu.Lock()
			delete(b.launcher.pages, b)
			b.launcher.mu.Unlock()
		}

		// Only cleanup temp data dir if we created it (not user-provided)
		if b.userDataDir != "" && b.launcher != nil && !b.launcher.shouldPreserveUserDataDir(b.userDataDir) {
			removeDirWithRetry(b.userDataDir, 3*time.Second)
			b.launcher.mu.Lock()
			delete(b.launcher.tempDirs, b.userDataDir)
			b.launcher.mu.Unlock()
		}
		b.userDataDir = ""
	})
}

func removeDirWithRetry(dir string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for {
		err := os.RemoveAll(dir)
		if err == nil || os.IsNotExist(err) {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// taken from playwright
var headlessFlags = []string{
	"--disable-field-trial-config", // https://source.chromium.org/chromium/chromium/src/+/main:testing/variations/README.md
	"--disable-background-networking",
	"--enable-features=NetworkService,NetworkServiceInProcess",
	"--disable-background-timer-throttling",
	"--disable-backgrounding-occluded-windows",
	"--disable-back-forward-cache", // Avoids surprises like main request not being intercepted during page.goBack().
	"--disable-breakpad",
	"--disable-client-side-phishing-detection",
	"--disable-component-extensions-with-background-pages",
	"--disable-component-update", // Avoids unneeded network activity after startup.
	"--no-default-browser-check",
	"--disable-default-apps",
	"--disable-dev-shm-usage",
	"--disable-extensions",
	// AvoidUnnecessaryBeforeUnloadCheckSync - https://github.com/microsoft/playwright/issues/14047
	// Translate - https://github.com/microsoft/playwright/issues/16126
	// HttpsUpgrades - https://github.com/microsoft/playwright/pull/27605
	// PaintHolding - https://github.com/microsoft/playwright/issues/28023
	"--disable-features=ImprovedCookieControls,LazyFrameLoading,GlobalMediaControls,DestroyProfileOnBrowserClose,MediaRouter,DialMediaRouteProvider,AcceptCHFrame,AutoExpandDetailsElement,CertificateTransparencyComponentUpdater,AvoidUnnecessaryBeforeUnloadCheckSync,Translate,HttpsUpgrades,PaintHolding",
	"--allow-pre-commit-input",
	"--disable-hang-monitor",
	"--disable-popup-blocking",
	"--disable-prompt-on-repost",
	"--disable-renderer-backgrounding",
	"--force-color-profile=srgb",
	"--metrics-recording-only",
	"--no-first-run",
	"--enable-automation",
	"--password-store=basic",
	"--use-mock-keychain",
	// See https://chromium-review.googlesource.com/c/chromium/src/+/2436773
	"--no-service-autorun",
	"--export-tagged-pdf",
	// https://chromium-review.googlesource.com/c/chromium/src/+/4853540
	"--disable-search-engine-choice-screen",
	// https://issues.chromium.org/41491762
	"--unsafely-disable-devtools-self-xss-warnings",
}
