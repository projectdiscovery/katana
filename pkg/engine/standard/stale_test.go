package standard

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
	"github.com/stretchr/testify/require"
)

// newStaleSite serves a hub page that links to ten pages, each of which only
// links back to pages that are already known.
func newStaleSite(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	t.Cleanup(srv.Close)
	return srv
}

func crawlVisited(t *testing.T, srv *httptest.Server, stalePages int) (visited int, err error) {
	t.Helper()
	var mu sync.Mutex
	options, optErr := types.NewCrawlerOptions(&types.Options{
		MaxDepth:     5,
		FieldScope:   "rdn",
		BodyReadSize: math.MaxInt,
		Timeout:      2,
		Retries:      1,
		Concurrency:  1,
		Parallelism:  1,
		RateLimit:    150,
		Strategy:     "breadth-first",
		Silent:       true,
		StalePages:   stalePages,
		OnResult: func(r output.Result) {
			mu.Lock()
			defer mu.Unlock()
			if r.Response != nil {
				visited++
			}
		},
	})
	require.NoError(t, optErr)
	t.Cleanup(func() { _ = options.Close() })
	crawler, newErr := New(options)
	require.NoError(t, newErr)
	t.Cleanup(func() { _ = crawler.Close() })

	err = crawler.Crawl(srv.URL)
	mu.Lock()
	defer mu.Unlock()
	return visited, err
}

func TestCrawlStopsWhenSurfaceStopsGrowing(t *testing.T) {
	srv := newStaleSite(t)

	full, err := crawlVisited(t, srv, 0)
	require.NoError(t, err)
	require.Equal(t, 11, full, "without -stale-pages every page is visited")

	stopped, err := crawlVisited(t, srv, 2)
	require.NoError(t, err, "stopping on a stale surface is a normal finish")
	require.Less(t, stopped, full)
	require.GreaterOrEqual(t, stopped, 3, "the hub and two stale pages are visited before stopping")
}
