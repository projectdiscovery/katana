package crawler

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// waitFormNavigationSettled waits until the navigation a form submit started
// has loaded its response page. The server sees the POST before the browser
// finishes that navigation, and a Navigate issued while it is still pending
// can stall until its deadline on a slow runner.
func waitFormNavigationSettled(t *testing.T, page *browser.BrowserPage, id string) {
	t.Helper()
	require.Eventually(t, func() bool {
		res, err := page.Timeout(5 * time.Second).Eval(`() => document.readyState === 'complete' ? location.pathname : ''`)
		return err == nil && res.Value.String() == "/"+id
	}, 30*time.Second, 100*time.Millisecond, "form %q navigation did not settle", id)
}

// Chrome does not submit a form with an invalid field, so a filled value
// outside the field's constraints loses the request the form would send.
func TestFormFillSatisfiesFieldConstraints(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	var mu sync.Mutex
	posts := map[string]int{}
	postedValues := map[string]url.Values{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			vals := url.Values{}
			for k, v := range r.PostForm {
				vals[k] = append([]string(nil), v...)
			}
			mu.Lock()
			posts[r.URL.Path]++
			postedValues[r.URL.Path] = vals
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form id="length" action="/length" method="post">
				<input type="text" name="code" minlength="10" required>
				<button type="submit">Go</button>
			</form>
			<form id="tooshort" action="/tooshort" method="post">
				<input type="text" name="short" value="abc" minlength="10" required>
				<input type="text" name="sym" value="😀" minlength="5">
				<button type="submit">Go</button>
			</form>
			<form id="shortpattern" action="/shortpattern" method="post">
				<input type="text" name="pin" minlength="4" pattern="[0-9]{2}">
				<button type="submit">Go</button>
			</form>
			<form id="lowered" action="/lowered" method="post">
				<input type="text" name="lo" maxlength="10" oninput="this.maxLength = 2">
				<button type="submit">Go</button>
			</form>
			<form id="step" action="/step" method="post">
				<input type="number" name="n" min="0" max="1" step="0.3">
				<button type="submit">Go</button>
			</form>
			<form id="maxstep" action="/maxstep" method="post">
				<input type="number" name="m" max="10" step="3">
				<button type="submit">Go</button>
			</form>
			<form id="dateoor" action="/dateoor" method="post">
				<input type="date" name="d" value="2020-01-01" min="2025-01-01">
				<button type="submit">Go</button>
			</form>
		</body></html>`)
	}))
	t.Cleanup(srv.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	c := gateCrawler(false)

	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	t.Cleanup(func() { l.PutBrowserToPool(page) })
	for _, id := range []string{"length", "tooshort", "shortpattern", "lowered", "step", "maxstep"} {
		// bounded: a navigation that never settles must fail the test, not hang it
		loading := page.Timeout(20 * time.Second)
		require.NoError(t, loading.Navigate(srv.URL+"/"))
		require.NoError(t, loading.WaitLoad())
		require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, id)))
		require.Eventually(t, func() bool {
			mu.Lock()
			defer mu.Unlock()
			return posts["/"+id] == 1
		}, 30*time.Second, 100*time.Millisecond, "form %q was not submitted", id)
		waitFormNavigationSettled(t, page, id)
	}

	// a late second submit of the last form must fail the test too
	time.Sleep(time.Second)

	// Out-of-range date inputs must not be cleared by numeric range repair.
	loading := page.Timeout(20 * time.Second)
	require.NoError(t, loading.Navigate(srv.URL+"/"))
	require.NoError(t, loading.WaitLoad())
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "dateoor")))
	dateVal, err := page.Eval(`() => document.querySelector('#dateoor input[name="d"]').value`)
	require.NoError(t, err)
	require.Equal(t, "2020-01-01", dateVal.Value.String(), "out-of-range date input must not be cleared")

	// leaving the page stops further submits, and Close waits for the posts
	// already sent, so none lands after the counts are read
	require.NoError(t, page.Timeout(20*time.Second).Navigate("about:blank"))
	srv.Close()
	mu.Lock()
	gotPosts := maps.Clone(posts)
	gotValues := maps.Clone(postedValues)
	mu.Unlock()
	for _, id := range []string{"length", "tooshort", "shortpattern", "lowered", "step", "maxstep"} {
		require.Equal(t, 1, gotPosts["/"+id], "form %q was submitted more than once", id)
	}
	require.GreaterOrEqual(t, len(gotValues["/length"].Get("code")), 10)
	require.GreaterOrEqual(t, len(gotValues["/tooshort"].Get("short")), 10)
	require.Equal(t, "😀😀😀", gotValues["/tooshort"].Get("sym"), "padding uses whole code points")
	require.Regexp(t, `^[0-9]{2}$`, gotValues["/shortpattern"].Get("pin"), "padding that breaks the pattern is undone")
	require.LessOrEqual(t, len(gotValues["/lowered"].Get("lo")), 2, "a value past a maxlength the page lowered is cut")
	require.Equal(t, "0", gotValues["/step"].Get("n"))
	require.Equal(t, "0", gotValues["/maxstep"].Get("m"))
}
