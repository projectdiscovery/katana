package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// Chrome does not submit a form with an invalid field, so a filled value
// outside the field's constraints loses the request the form would send.
func TestFormFillSatisfiesFieldConstraints(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	var mu sync.Mutex
	posts := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			mu.Lock()
			posts[r.URL.Path]++
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form id="length" action="/length" method="post">
				<input type="text" name="code" minlength="10" required>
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
	for _, id := range []string{"length", "step", "maxstep"} {
		// bounded: a navigation that never settles must fail the test, not hang it
		loading := page.Timeout(20 * time.Second)
		require.NoError(t, loading.Navigate(srv.URL+"/"))
		require.NoError(t, loading.WaitLoad())
		require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, id)))
		require.Eventually(t, func() bool {
			mu.Lock()
			defer mu.Unlock()
			return posts["/"+id] == 1
		}, 5*time.Second, 100*time.Millisecond, "form %q was not submitted", id)
	}
}
