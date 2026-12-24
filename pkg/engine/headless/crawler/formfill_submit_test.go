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
		return ""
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
}
