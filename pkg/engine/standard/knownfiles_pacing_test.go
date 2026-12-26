package standard

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

func newKnownFilesCrawler(t *testing.T, knownFiles string, headers []string) (*Crawler, func()) {
	t.Helper()
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:      2,
		FieldScope:    "rdn",
		BodyReadSize:  math.MaxInt,
		Timeout:       5,
		Retries:       0,
		Concurrency:   1,
		Parallelism:   1,
		RateLimit:     150,
		Strategy:      "breadth-first",
		Silent:        true,
		KnownFiles:    knownFiles,
		CustomHeaders: headers,
		OnResult:      func(output.Result) {},
	})
	require.NoError(t, err)
	crawler, err := New(options)
	require.NoError(t, err)
	return crawler, func() {
		_ = crawler.Close()
		_ = options.Close()
	}
}

// A known file is fetched with the crawl's own headers: a site that serves
// robots.txt only to a client the crawl is authenticated as still gives the
// crawl its directives.
func TestKnownFilesCarryTheCrawlHeaders(t *testing.T) {
	var mu sync.Mutex
	var robotsAuthorized bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		switch r.URL.Path {
		case "/robots.txt":
			if r.Header.Get("X-Crawl-Key") != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			robotsAuthorized = true
			mu.Unlock()
			_, _ = fmt.Fprint(w, "User-agent: *\nDisallow: /from-robots/\n")
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, "<html><body>%s</body></html>", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	crawler, closeCrawler := newKnownFilesCrawler(t, "robotstxt", []string{"X-Crawl-Key: secret"})
	defer closeCrawler()

	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.True(t, robotsAuthorized, "the crawl's header did not reach the robots.txt request")
}

// A host that throttles a known file has asked the crawl to slow down, and the
// rest of that host's known files wait the time it asked for.
func TestAThrottledKnownFilePacesTheRest(t *testing.T) {
	var mu sync.Mutex
	fetched := map[string]time.Time{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched[r.URL.Path] = time.Now()
		mu.Unlock()
		if r.URL.Path == "/robots.txt" {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, "User-agent: *\nDisallow:\n")
	}))
	t.Cleanup(srv.Close)

	crawler, closeCrawler := newKnownFilesCrawler(t, "all", nil)
	defer closeCrawler()

	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	throttledAt, ok := fetched["/robots.txt"]
	require.True(t, ok, "robots.txt was not fetched")
	var nextPath string
	var nextAt time.Time
	for path, at := range fetched {
		if path == "/robots.txt" {
			continue
		}
		if nextAt.IsZero() || at.Before(nextAt) {
			nextPath, nextAt = path, at
		}
	}
	require.NotEmpty(t, nextPath, "no known file was fetched after the throttled one")
	require.GreaterOrEqual(t, nextAt.Sub(throttledAt), 1900*time.Millisecond,
		"the known file %s was fetched %s after the host asked for 2s", nextPath, nextAt.Sub(throttledAt))
}
