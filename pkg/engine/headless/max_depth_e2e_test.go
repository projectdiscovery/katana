package headless_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/internal/testutils/browserlimit"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler"
	"github.com/stretchr/testify/require"
)

// -d caps how far a crawl follows a page's links: a page reached through a link
// on a page that is already at the limit is not requested. The crawl queue skips
// an action whose depth is past the limit, so the depth has to travel with the
// action the page queues.
func TestE2E_Crawl_RespectsMaxDepth(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)

	var mu sync.Mutex
	hits := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><a href="/one">one</a></body></html>`)
		case "/one":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><a href="/two">two</a></body></html>`)
		default:
			_, _ = fmt.Fprintf(w, `<!doctype html><html><body>%s</body></html>`, r.URL.Path)
		}
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	c, err := crawler.New(crawler.Options{
		Context:            ctx,
		MaxBrowsers:        1,
		MaxDepth:           1,
		MaxCrawlDuration:   90 * time.Second,
		PageMaxTimeout:     15 * time.Second,
		PageLoadStrategy:   "load",
		UseInstalledChrome: true,
		NoSandbox:          true,
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		ScopeValidator:     func(u string) bool { return strings.HasPrefix(u, server.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	require.NoError(t, c.Crawl(server.URL+"/"))

	mu.Lock()
	defer mu.Unlock()
	require.Positive(t, hits["/"], "the seed is requested, hits=%v", hits)
	require.Positive(t, hits["/one"], "a link on the seed is depth 1 and is requested, hits=%v", hits)
	require.Zero(t, hits["/two"], "a link on a depth-1 page is past -d 1 and is not requested, hits=%v", hits)
}
