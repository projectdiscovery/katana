package crawler

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// chromiumForTests picks the browser binary for browser-backed tests: the
// KATANA_TEST_CHROME environment variable wins, then rod's default Chrome
// lookup; without either the test is skipped (CI runs without a browser).
func chromiumForTests(t *testing.T) string {
	t.Helper()
	if path := os.Getenv("KATANA_TEST_CHROME"); path != "" {
		return path
	}
	if path, _ := launcher.LookPath(); path != "" {
		// the found browser, not the launcher default: an empty path lets the
		// launcher fall back to its own route, which prefers chrome-headless-shell
		// on linux and would silently test a different binary than the lookup
		return path
	}
	t.Skip("no chrome/chromium available (set KATANA_TEST_CHROME to run this test)")
	return ""
}

// TestProcessFormSubmitsCoveredJSForm pins the JS-click fallback in
// processForm: rod Element.Click fails when the submit control is covered
// ("max sleep count 3 exceeded" after the covered retries), so forms on such
// pages were never submitted. The fallback submits through the page's own
// submit handler (here a fetch-based one) and the POST must reach the server.
func TestProcessFormSubmitsCoveredJSForm(t *testing.T) {
	chromium := chromiumForTests(t)

	var postHit atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form id="f">
				<input name="email" type="email">
				<input name="password" type="password">
				<button>Sign in</button>
			</form>
			<div style="position:fixed;top:0;left:0;width:100vw;height:100vh;z-index:9999"></div>
			<script>
				var f = document.getElementById("f");
				f.addEventListener("submit", function (e) {
					e.preventDefault();
					fetch("/api/login", { method: "POST", headers: {"Content-Type": "application/json"}, body: "{}" });
				});
			</script></body></html>`)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		postHit.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	launcher, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath: chromium,
		MaxBrowsers:  1,
		NoSandbox:    true,
	})
	require.NoError(t, err)
	defer launcher.Close()

	page, err := launcher.GetPageFromPool()
	require.NoError(t, err)
	defer func() { launcher.PutBrowserToPool(page) }()
	require.NoError(t, page.Navigate(server.URL+"/login"))
	require.NoError(t, page.WaitLoad())

	forms, err := page.GetAllForms()
	require.NoError(t, err)
	require.Len(t, forms, 1)

	c := &Crawler{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.options.AutomaticFormFill = true

	require.NoError(t, c.processForm(context.Background(), page, forms[0]))

	// the fetch POST fires asynchronously once the page submit handler runs
	require.Eventually(t, func() bool {
		return postHit.Load() > 0
	}, 10*time.Second, 100*time.Millisecond,
		"form submission never reached the server: rod click failed and the JS-click fallback did not submit")
	// exactly one POST: a fallback that retried the click after a lost CDP
	// response would land a second submission
	time.Sleep(500 * time.Millisecond)
	require.Equal(t, int32(1), postHit.Load(), "the form must be submitted exactly once")
}

// TestProcessFormHoverEnablesButton pins the hover-before-enablement order of
// the submit click. A control a page script enables on mouseover stays
// disabled through an enablement wait that runs before the pointer moves, so
// the fallback would JS-click the disabled control (which dispatches nothing)
// and report success with no submission. The pointer moves first, like rod's
// own Click, so the hover-enabled control is enabled by the time the wait
// runs and the real click lands.
func TestProcessFormHoverEnablesButton(t *testing.T) {
	chromium := chromiumForTests(t)

	var postHit atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form id="f" action="/api/login" method="post">
				<input name="email" type="email">
				<input name="password" type="password">
				<button id="b" disabled>Sign in</button>
			</form>
			<script>
				var b = document.getElementById("b");
				b.addEventListener("mousemove", function () { b.disabled = false; });
				var f = document.getElementById("f");
				f.addEventListener("submit", function (e) {
					e.preventDefault();
					fetch("/api/login", { method: "POST", headers: {"Content-Type": "application/json"}, body: "{}" });
				});
			</script></body></html>`)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		postHit.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath: chromium,
		MaxBrowsers:  1,
		NoSandbox:    true,
	})
	require.NoError(t, err)
	defer l.Close()

	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	defer func() { l.PutBrowserToPool(page) }()
	require.NoError(t, page.Navigate(server.URL+"/login"))
	require.NoError(t, page.WaitLoad())

	forms, err := page.GetAllForms()
	require.NoError(t, err)
	require.Len(t, forms, 1)

	c := &Crawler{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.options.AutomaticFormFill = true

	require.NoError(t, c.processForm(context.Background(), page, forms[0]))
	require.Eventually(t, func() bool {
		return postHit.Load() > 0
	}, 10*time.Second, 100*time.Millisecond,
		"the hover-enabled control was never submitted: the enablement wait ran before the pointer moved")
	time.Sleep(500 * time.Millisecond)
	require.Equal(t, int32(1), postHit.Load(), "the form must be submitted exactly once")
}

// TestProcessFormDisabledSubmitSurfacesError pins the enablement failure path:
// a permanently disabled control dispatches nothing, so the JS fallback cannot
// submit it - the failure must surface like the queued path's did, not report
// a successful no-op.
func TestProcessFormDisabledSubmitSurfacesError(t *testing.T) {
	chromium := chromiumForTests(t)

	var postHit atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form id="f" action="/api/login" method="post">
				<input name="email" type="email">
				<input name="password" type="password">
				<button id="b" disabled>Sign in</button>
			</form>
		</body></html>`)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		postHit.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath: chromium,
		MaxBrowsers:  1,
		NoSandbox:    true,
	})
	require.NoError(t, err)
	defer l.Close()

	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	defer func() { l.PutBrowserToPool(page) }()
	require.NoError(t, page.Navigate(server.URL+"/login"))
	require.NoError(t, page.WaitLoad())

	forms, err := page.GetAllForms()
	require.NoError(t, err)
	require.Len(t, forms, 1)

	c := &Crawler{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.options.AutomaticFormFill = true

	err = c.processForm(context.Background(), page, forms[0])
	require.Error(t, err, "a never-enabled submit control must fail the fill, not report success")
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, int32(0), postHit.Load(), "nothing may be dispatched for a disabled control")
}

// TestProcessFormSkipsSubmitTargetTurnedDestructive pins the dispatch-time
// destructive recheck. The pre-fill guard runs before the bounded stability
// wait, and the page has the whole wait to move the submit target: an animated
// button whose page turns the form into /logout during the wait must be
// skipped here, not submitted by the JS fallback.
func TestProcessFormSkipsSubmitTargetTurnedDestructive(t *testing.T) {
	chromium := chromiumForTests(t)

	var logoutHit atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><head><style>
				@keyframes resize { from { width: 80px } to { width: 200px } }
				#b { animation: resize 0.3s ease-in-out infinite alternate; }
			</style></head><body>
			<form id="f" action="/api/login" method="post">
				<input name="email" type="email">
				<input name="password" type="password">
				<button id="b">Sign in</button>
			</form>
			<script>
				// after the form was filled and judged, well inside the
				// stability wait the animated button burns
				setTimeout(function () { document.getElementById("f").action = "/logout"; }, 1500);
			</script></body></html>`)
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, _ *http.Request) {
		logoutHit.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath: chromium,
		MaxBrowsers:  1,
		NoSandbox:    true,
	})
	require.NoError(t, err)
	defer l.Close()

	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	defer func() { l.PutBrowserToPool(page) }()
	require.NoError(t, page.Navigate(server.URL+"/login"))
	require.NoError(t, page.WaitLoad())

	forms, err := page.GetAllForms()
	require.NoError(t, err)
	require.Len(t, forms, 1)

	c := &Crawler{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.options.AutomaticFormFill = true

	require.NoError(t, c.processForm(context.Background(), page, forms[0]),
		"a destructive submit target is skipped, not an error")
	// the submission the recheck prevents is a navigation that resolves
	// asynchronously; wait out that window before asserting none came
	require.Never(t, func() bool {
		return logoutHit.Load() > 0
	}, 2*time.Second, 100*time.Millisecond,
		"the form must not submit after its target turned destructive")
}

// TestProcessFormSubmitsLateEnabledControl pins the settled path's enablement
// wait: a control that is disabled when the form is discovered but enables a
// moment later (hydration, script load) must be waited for and clicked for
// real, not reported as never enabled. The enablement wait has its own
// cancelable budget, bounded by rod's page sleeper (three ~100ms polls), so a
// late enable inside that span still submits.
func TestProcessFormSubmitsLateEnabledControl(t *testing.T) {
	chromium := chromiumForTests(t)

	var postHit atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form id="f" action="/api/login" method="post">
				<input name="email" type="email">
				<input name="password" type="password">
				<button id="b" disabled>Sign in</button>
			</form>
			<script>
				setTimeout(function () { document.getElementById("b").disabled = false; }, 250);
				var f = document.getElementById("f");
				f.addEventListener("submit", function (e) {
					e.preventDefault();
					fetch("/api/login", { method: "POST", headers: {"Content-Type": "application/json"}, body: "{}" });
				});
			</script></body></html>`)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		postHit.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath: chromium,
		MaxBrowsers:  1,
		NoSandbox:    true,
	})
	require.NoError(t, err)
	defer l.Close()

	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	defer func() { l.PutBrowserToPool(page) }()
	require.NoError(t, page.Navigate(server.URL+"/login"))
	require.NoError(t, page.WaitLoad())

	forms, err := page.GetAllForms()
	require.NoError(t, err)
	require.Len(t, forms, 1)

	c := &Crawler{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.options.AutomaticFormFill = true

	require.NoError(t, c.processForm(context.Background(), page, forms[0]),
		"a control that enables during the enablement wait must submit")
	require.Eventually(t, func() bool {
		return postHit.Load() > 0
	}, 10*time.Second, 100*time.Millisecond,
		"the late-enabled control was never submitted")
	time.Sleep(500 * time.Millisecond)
	require.Equal(t, int32(1), postHit.Load(), "the form must be submitted exactly once")
}

// TestProcessFormSubmitsAnimatedButton pins the bounded pre-dispatch stability
// phase of processForm. A perpetually animated submit control never settles:
// rod's Click resolves it through WaitInteractable, whose ScrollIntoView waits
// on WaitStableRAF - a loop without a retry cap that only a context deadline
// can end, so the wait ends in a context error rather than the
// MaxSleepCountError the old fallback caught (or spins until the page context
// does), and the form went unsubmitted on exactly such pages. The bounded
// stability phase times out on its own terms and the JS-level click dispatches
// the submit without a stability requirement.
func TestProcessFormSubmitsAnimatedButton(t *testing.T) {
	chromium := chromiumForTests(t)

	var postHit atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><head><style>
				@keyframes resize { from { width: 80px } to { width: 200px } }
				#b { animation: resize 0.3s ease-in-out infinite alternate; }
			</style></head><body>
				<form id="f">
					<input name="email" type="email">
					<input name="password" type="password">
					<button id="b">Sign in</button>
				</form>
				<script>
					var f = document.getElementById("f");
					f.addEventListener("submit", function (e) {
						e.preventDefault();
						fetch("/api/login", { method: "POST", headers: {"Content-Type": "application/json"}, body: "{}" });
					});
				</script></body></html>`)
	})
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, _ *http.Request) {
		postHit.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath: chromium,
		MaxBrowsers:  1,
		NoSandbox:    true,
	})
	require.NoError(t, err)
	defer l.Close()

	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	defer func() { l.PutBrowserToPool(page) }()
	require.NoError(t, page.Navigate(server.URL+"/login"))
	require.NoError(t, page.WaitLoad())

	forms, err := page.GetAllForms()
	require.NoError(t, err)
	require.Len(t, forms, 1)

	c := &Crawler{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	c.options.AutomaticFormFill = true

	// a bound a live crawl would recognize: the stability phase times out on
	// its own 8s well inside it
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, c.processForm(ctx, page, forms[0]))

	// the fetch POST fires once the stability phase gives up on the animated
	// shape and the JS-click fallback runs; the phase burns its full bound
	// first, so the window covers it with margin
	require.Eventually(t, func() bool {
		return postHit.Load() > 0
	}, 30*time.Second, 100*time.Millisecond,
		"form submission never reached the server: the animated button never settled and the JS-click fallback did not submit")
	// exactly one POST: a fallback that retried the click after a lost CDP
	// response would land a second submission
	time.Sleep(500 * time.Millisecond)
	require.Equal(t, int32(1), postHit.Load(), "the form must be submitted exactly once")
}
