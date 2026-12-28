package headless_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/happyhackingspace/dit"
	"github.com/projectdiscovery/katana/internal/testutils/authlab"
	"github.com/projectdiscovery/katana/internal/testutils/browserlimit"
	"github.com/projectdiscovery/katana/pkg/engine/headless/auth"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

var (
	sharedChromeOnce sync.Once
	sharedChrome     *launcher.Launcher
	sharedChromeWS   string
	sharedChromeErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if sharedChrome != nil {
		sharedChrome.Kill()
	}
	os.Exit(code)
}

func skipIfNoBrowser(t *testing.T) {
	t.Helper()
	if path, found := launcher.LookPath(); !found || path == "" {
		t.Skip("chrome/chromium not found, skipping recorded-flow crawl e2e")
	}
}

func sharedBrowserWSURL(t *testing.T) string {
	t.Helper()
	skipIfNoBrowser(t)
	sharedChromeOnce.Do(func() {
		path, found := launcher.LookPath()
		if !found || path == "" {
			sharedChromeErr = errors.New("chrome/chromium not found")
			return
		}
		l := launcher.New().Bin(path).Headless(true).NoSandbox(true).Leakless(true)
		ws, err := l.Launch()
		if err != nil {
			l.Kill()
			sharedChromeErr = err
			return
		}
		sharedChrome = l
		sharedChromeWS = ws
	})
	require.NoError(t, sharedChromeErr)
	return sharedChromeWS
}

func writeTempFlow(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "flow.json")
	require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	return path
}

type resultCollector struct {
	mu   sync.Mutex
	urls []string
}

func (c *resultCollector) callback(rr *output.Result) {
	if rr == nil || rr.Request == nil {
		return
	}
	c.mu.Lock()
	c.urls = append(c.urls, rr.Request.URL)
	c.mu.Unlock()
}

func (c *resultCollector) list() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.urls))
	copy(out, c.urls)
	return out
}

func containsURL(urls []string, substr string) bool {
	for _, u := range urls {
		if strings.Contains(u, substr) {
			return true
		}
	}
	return false
}

func TestE2E_Crawl_WithRecordedFlow_DiscoversGatedPages(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)

	lab, err := authlab.Start()
	require.NoError(t, err)
	t.Cleanup(func() { _ = lab.Close() })

	flowPath := writeTempFlow(t, authlab.ChromeRecordingSimple(lab.URL))
	steps, err := auth.StepsFromFile(flowPath, authlab.Username, authlab.Password)
	require.NoError(t, err)

	collector := &resultCollector{}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	c, err := crawler.New(crawler.Options{
		Context:            ctx,
		MaxBrowsers:        1,
		MaxDepth:           2,
		PageMaxTimeout:     30 * time.Second,
		UseInstalledChrome: true,
		NoSandbox:          true,
		AuthUsername:       authlab.Username,
		AuthPassword:       authlab.Password,
		AuthSteps:          steps,
		RequestCallback:    collector.callback,
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		ScopeValidator:     func(u string) bool { return strings.HasPrefix(u, lab.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	require.NoError(t, c.Crawl(lab.URL+"/app/dashboard"))

	urls := collector.list()
	require.True(t, containsURL(urls, "/app/dashboard") || lab.DashboardHits.Load() > 0,
		"expected dashboard visit, urls=%v", urls)
	require.True(t, containsURL(urls, "/app/secret") || lab.SecretHits.Load() > 0,
		"recorded flow should unlock gated /app/secret during crawl, urls=%v secretHits=%d",
		urls, lab.SecretHits.Load())
	require.GreaterOrEqual(t, lab.LoginPosts.Load(), int64(1), "login must have been submitted")
	require.Equal(t, int64(0), lab.LogoutHits.Load(), "authenticated crawl must skip logout links")
}

func TestE2E_Crawl_WithoutAuth_CannotReachSecret(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)

	lab, err := authlab.Start()
	require.NoError(t, err)
	t.Cleanup(func() { _ = lab.Close() })

	collector := &resultCollector{}
	// Bound the crawl with MaxCrawlDuration so CI (cold Chrome cache / slow
	// runners) exits cleanly instead of relying on the parent context deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	c, err := crawler.New(crawler.Options{
		Context:            ctx,
		MaxBrowsers:        1,
		MaxDepth:           1,
		MaxCrawlDuration:   30 * time.Second,
		PageMaxTimeout:     15 * time.Second,
		UseInstalledChrome: true,
		NoSandbox:          true,
		RequestCallback:    collector.callback,
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		ScopeValidator:     func(u string) bool { return strings.HasPrefix(u, lab.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	// Start from the public home — without a recorded flow the crawler should
	// never successfully fetch the gated secret page content.
	require.NoError(t, c.Crawl(lab.URL+"/"))
	urls := collector.list()
	require.NotEmpty(t, urls, "crawl must produce some public-page traffic")
	require.Equal(t, int64(0), lab.SecretHits.Load(), "unauthenticated crawl must not hit /app/secret")
	require.False(t, containsURL(urls, "/app/secret"))
}

func TestE2E_Crawl_UsernameFirstRecordedFlow(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)

	lab, err := authlab.Start()
	require.NoError(t, err)
	t.Cleanup(func() { _ = lab.Close() })

	steps, err := auth.StepsFromData([]byte(authlab.ChromeRecordingStep(lab.URL)), authlab.Username, authlab.Password)
	require.NoError(t, err)

	collector := &resultCollector{}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	c, err := crawler.New(crawler.Options{
		Context:            ctx,
		MaxBrowsers:        1,
		MaxDepth:           2,
		PageMaxTimeout:     30 * time.Second,
		UseInstalledChrome: true,
		NoSandbox:          true,
		AuthUsername:       authlab.Username,
		AuthPassword:       authlab.Password,
		AuthSteps:          steps,
		RequestCallback:    collector.callback,
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		ScopeValidator:     func(u string) bool { return strings.HasPrefix(u, lab.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	require.NoError(t, c.Crawl(lab.URL+"/app/dashboard"))
	require.GreaterOrEqual(t, lab.LoginPosts.Load(), int64(1))
	require.True(t, containsURL(collector.list(), "/app/secret") || lab.SecretHits.Load() > 0,
		"username-first recorded flow should unlock secret pages")
	require.Equal(t, int64(0), lab.LogoutHits.Load(), "authenticated crawl must skip logout links")
}

func TestE2E_Crawl_RecordedFlowWithoutSessionFails(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)

	lab, err := authlab.Start()
	require.NoError(t, err)
	t.Cleanup(func() { _ = lab.Close() })

	// Every step succeeds, but clicking a field is not a login. This is the
	// stale-recording false positive that used to set loggedIn unconditionally.
	steps := []auth.LoginStep{
		{Action: "navigate", Value: lab.URL + "/login"},
		{Action: "click", Selector: "#email"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	c, err := crawler.New(crawler.Options{
		Context:            ctx,
		MaxBrowsers:        1,
		MaxDepth:           1,
		PageMaxTimeout:     15 * time.Second,
		UseInstalledChrome: true,
		NoSandbox:          true,
		AuthSteps:          steps,
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		ScopeValidator:     func(u string) bool { return strings.HasPrefix(u, lab.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	err = c.Crawl(lab.URL + "/app/dashboard")
	require.ErrorContains(t, err, "did not establish authenticated browser state")
	require.Equal(t, int64(0), lab.DashboardHits.Load())
}

func TestE2E_Crawl_RecordedFlowRejectsWrongCredentials(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)

	lab, err := authlab.Start()
	require.NoError(t, err)
	t.Cleanup(func() { _ = lab.Close() })
	steps, err := auth.StepsFromData(
		[]byte(authlab.ChromeRecordingSimple(lab.URL)),
		authlab.Username,
		authlab.Password,
	)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	c, err := crawler.New(crawler.Options{
		Context:            ctx,
		MaxBrowsers:        1,
		MaxDepth:           1,
		PageMaxTimeout:     15 * time.Second,
		UseInstalledChrome: true,
		NoSandbox:          true,
		AuthUsername:       authlab.Username,
		AuthPassword:       "wrong-password",
		AuthSteps:          steps,
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		ScopeValidator:     func(u string) bool { return strings.HasPrefix(u, lab.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	require.ErrorContains(t, c.Crawl(lab.URL+"/app/dashboard"), "did not establish authenticated browser state")
	require.GreaterOrEqual(t, lab.LoginPosts.Load(), int64(1))
	require.Equal(t, int64(0), lab.DashboardHits.Load())
	require.Equal(t, int64(0), lab.SecretHits.Load())
}

func TestE2E_Crawl_StaleRecordedFlowFallsBackToAutoLogin(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)

	lab, err := authlab.Start()
	require.NoError(t, err)
	t.Cleanup(func() { _ = lab.Close() })
	classifier, err := dit.New()
	require.NoError(t, err)

	// The recording is stale but leaves the login form available. Correct
	// configured credentials must still be tried by the auto-login fallback.
	steps := []auth.LoginStep{
		{Action: "navigate", Value: lab.URL + "/login"},
		{Action: "click", Selector: "#email"},
	}
	collector := &resultCollector{}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	c, err := crawler.New(crawler.Options{
		Context:            ctx,
		MaxBrowsers:        1,
		MaxDepth:           2,
		PageMaxTimeout:     15 * time.Second,
		UseInstalledChrome: true,
		NoSandbox:          true,
		AuthUsername:       authlab.Username,
		AuthPassword:       authlab.Password,
		AuthSteps:          steps,
		DitClassifier:      classifier,
		RequestCallback:    collector.callback,
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		ScopeValidator:     func(u string) bool { return strings.HasPrefix(u, lab.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	require.NoError(t, c.Crawl(lab.URL+"/app/dashboard"))
	require.GreaterOrEqual(t, lab.LoginPosts.Load(), int64(1))
	require.True(t, containsURL(collector.list(), "/app/secret") || lab.SecretHits.Load() > 0,
		"auto-login fallback should unlock secret pages")
}

func TestE2E_Crawl_StaleRecordedFlowWrongPasswordWithoutFormFails(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)

	lab, err := authlab.Start()
	require.NoError(t, err)
	t.Cleanup(func() { _ = lab.Close() })
	classifier, err := dit.New()
	require.NoError(t, err)

	// The stale recording succeeds without a session, then the auto-login
	// fallback posts a wrong password and lands on a 401 page without a form.
	// No cookie or storage changed, so the fallback is not a session.
	steps := []auth.LoginStep{
		{Action: "navigate", Value: lab.URL + "/login"},
		{Action: "click", Selector: "#email"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	c, err := crawler.New(crawler.Options{
		Context:            ctx,
		MaxBrowsers:        1,
		MaxDepth:           1,
		PageMaxTimeout:     15 * time.Second,
		UseInstalledChrome: true,
		NoSandbox:          true,
		AuthUsername:       authlab.Username,
		AuthPassword:       "wrong-password",
		AuthSteps:          steps,
		DitClassifier:      classifier,
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		ScopeValidator:     func(u string) bool { return strings.HasPrefix(u, lab.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	require.ErrorContains(t, c.Crawl(lab.URL+"/app/dashboard"), "did not establish authenticated browser state")
	require.GreaterOrEqual(t, lab.LoginPosts.Load(), int64(1), "the wrong password was tried by the fallback")
	require.Equal(t, int64(0), lab.DashboardHits.Load())
}

func TestE2E_Crawl_RecordedFlowRequiresNavigate(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := crawler.New(crawler.Options{
		Context:     ctx,
		MaxBrowsers: 1,
		NoSandbox:   true,
		AuthSteps:   []auth.LoginStep{{Action: "click", Selector: "#submit"}},
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	require.ErrorContains(t, c.Crawl("https://example.com"), "must contain a navigate step")
}

func TestE2E_Crawl_AuthDoesNotConsumeCrawlDuration(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)

	lab, err := authlab.Start()
	require.NoError(t, err)
	t.Cleanup(func() { _ = lab.Close() })
	steps := []auth.LoginStep{
		{Action: "navigate", Value: lab.URL + "/login"},
		{Action: "wait", Value: "2500ms"},
		{Action: "fill", Selector: "#email", Value: "{{username}}"},
		{Action: "fill", Selector: "#password", Value: "{{password}}"},
		{Action: "click", Selector: "#submit"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	c, err := crawler.New(crawler.Options{
		Context:            ctx,
		MaxBrowsers:        1,
		MaxDepth:           1,
		MaxCrawlDuration:   2 * time.Second,
		PageMaxTimeout:     10 * time.Second,
		UseInstalledChrome: true,
		NoSandbox:          true,
		AuthUsername:       authlab.Username,
		AuthPassword:       authlab.Password,
		AuthSteps:          steps,
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		ScopeValidator:     func(u string) bool { return strings.HasPrefix(u, lab.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	require.NoError(t, c.Crawl(lab.URL+"/app/dashboard"))
	// The login redirect accounts for the first hit, so a second one proves the
	// crawl deadline started after the auth flow.
	require.GreaterOrEqual(t, lab.DashboardHits.Load(), int64(2),
		"crawl duration must begin after the auth flow")
}
