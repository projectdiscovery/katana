package crawler

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// -interactive applies -mdp to its root load, link clicks with target URLs, and
// popup loads so interactive exploration cannot bypass the per-domain cap.
func TestInteractiveCrawlEnforcesMaxDomainPages(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var page1Hits, page2Hits, popupChildHits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/page1":
			atomic.AddInt32(&page1Hits, 1)
			_, _ = fmt.Fprint(w, `<!doctype html><html><body>Page 1</body></html>`)
		case "/page2":
			atomic.AddInt32(&page2Hits, 1)
			_, _ = fmt.Fprint(w, `<!doctype html><html><body>Page 2</body></html>`)
		case "/popup":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><a href="/popup-child">Child</a></body></html>`)
		case "/popup-child":
			atomic.AddInt32(&popupChildHits, 1)
			_, _ = fmt.Fprint(w, `<!doctype html><html><body>Popup Child</body></html>`)
		default:
			_, _ = fmt.Fprint(w, `<!doctype html><html><body>
				<a href="/page1">Page 1</a>
				<a href="/page2">Page 2</a>
				<button onclick="window.open('/popup')">Popup</button>
			</body></html>`)
		}
	}))
	defer server.Close()

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	defer l.Close()

	c := &Crawler{
		logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		launcher: l,
		options: Options{
			MaxDomainPages:       2,
			PageMaxTimeout:       10 * time.Second,
			InteractionDepth:     3,
			InteractionMaxStates: 10,
			InteractionSelector:  "a, button",
		},
	}
	require.NoError(t, c.crawlInteractive(context.Background(), server.URL+"/root"))

	require.Equal(t, int32(1), atomic.LoadInt32(&page1Hits), "the first link uses the second slot")
	require.Equal(t, int32(0), atomic.LoadInt32(&page2Hits), "the second link is past -mdp and skipped")
	require.Equal(t, int32(0), atomic.LoadInt32(&popupChildHits), "the popup is past -mdp and not explored")
	require.EqualValues(t, 2, spentPages(c, "127.0.0.1"), "budget stays at the cap")
}
