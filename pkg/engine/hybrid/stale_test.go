package hybrid

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

func crawlHybrid(t *testing.T, srv *httptest.Server, opts types.Options) (err error) {
	t.Helper()
	opts.MaxDepth = 5
	opts.FieldScope = "rdn"
	opts.BodyReadSize = math.MaxInt
	opts.Timeout = 10
	opts.TimeStable = 1
	opts.Concurrency = 1
	opts.Parallelism = 1
	opts.RateLimit = 150
	opts.Strategy = "breadth-first"
	opts.Headless = true
	opts.HeadlessNoSandbox = true
	opts.Silent = true
	if opts.OnResult == nil {
		opts.OnResult = func(output.Result) {}
	}
	options, optErr := types.NewCrawlerOptions(&opts)
	require.NoError(t, optErr)
	t.Cleanup(func() { _ = options.Close() })
	crawler, newErr := New(options)
	require.NoError(t, newErr)
	t.Cleanup(func() { _ = crawler.Close() })
	return crawler.Crawl(srv.URL)
}

// the hub links to ten pages, each of which only links back to known pages
func TestHybridCrawlStopsWhenSurfaceStopsGrowing(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	var mu sync.Mutex
	var served map[string]bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		served[r.URL.Path] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			var links strings.Builder
			for i := 1; i <= 10; i++ {
				_, _ = fmt.Fprintf(&links, `<a href="/p%d">p%d</a>`, i, i)
			}
			_, _ = fmt.Fprintf(w, `<html><body>%s</body></html>`, links.String())
			return
		}
		_, _ = fmt.Fprintf(w, `<html><body><h1>%s</h1><a href="/">home</a><a href="/p1">first</a></body></html>`, r.URL.Path)
	}))
	defer srv.Close()

	count := func(stalePages, agents int) int {
		mu.Lock()
		served = map[string]bool{}
		mu.Unlock()
		require.NoError(t, crawlHybrid(t, srv, types.Options{StalePages: stalePages, BrowserAgents: agents}), "stopping on a stale surface is a normal finish")
		mu.Lock()
		defer mu.Unlock()
		pages := 0
		for path := range served {
			if path == "/" || strings.HasPrefix(path, "/p") {
				pages++
			}
		}
		return pages
	}

	full := count(0, 1)
	require.Equal(t, 11, full, "without -stale-pages every page is visited")
	stopped := count(2, 1)
	require.Less(t, stopped, full)
	require.GreaterOrEqual(t, stopped, 3, "the hub and two stale pages are visited before stopping")
	require.Less(t, count(2, 2), full, "browser agents stop on a stale surface too")
}

// an authenticated crawl must not request logout endpoints, but still crawls
// pages that only mention the word
func TestHybridAuthCrawlSkipsLogoutEndpoints(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	var mu sync.Mutex
	requested := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested[r.URL.Path] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = fmt.Fprint(w, `<html><body>
				<a href="/doLogout">out</a>
				<a href="/userlogout.php">out</a>
				<a href="/blog/logout-best-practices">article</a>
				<a href="/profile">profile</a>
			</body></html>`)
			return
		}
		_, _ = fmt.Fprintf(w, `<html><body><h1>%s</h1></body></html>`, r.URL.Path)
	}))
	defer srv.Close()

	require.NoError(t, crawlHybrid(t, srv, types.Options{AuthCredentials: "user:pass"}))

	mu.Lock()
	defer mu.Unlock()
	require.True(t, requested["/profile"], "ordinary links are still crawled")
	require.True(t, requested["/blog/logout-best-practices"], "an article about logout is still crawled")
	require.False(t, requested["/doLogout"], "doLogout must not be requested")
	require.False(t, requested["/userlogout.php"], "userlogout.php must not be requested")
}
