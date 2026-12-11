package standard

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// The http client follows a redirect inside the visit that made the request,
// so the redirect target is fetched without a queue entry of its own. A seed
// that redirects to www therefore fetches one page more than -mdp allows
// unless the followed redirect is charged against the same budget.
func TestCrawlMaxDomainPagesCountsFollowedRedirect(t *testing.T) {
	var mu sync.Mutex
	var fetched []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched = append(fetched, r.Host+r.URL.Path)
		mu.Unlock()
		switch {
		case r.Host == "example.com" && r.URL.Path == "/":
			http.Redirect(w, r, "http://www.example.com/", http.StatusFound)
		case r.URL.Path == "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a></body></html>`)
		default:
			_, _ = fmt.Fprintf(w, `<html><body>page %s</body></html>`, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	results := map[string]output.Result{}
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:       3,
		MaxDomainPages: 2,
		FieldScope:     "rdn",
		BodyReadSize:   math.MaxInt,
		Timeout:        5,
		Concurrency:    1,
		Parallelism:    1,
		RateLimit:      150,
		Strategy:       "breadth-first",
		Silent:         true,
		OnResult:       func(r output.Result) { results[r.Request.URL] = r },
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	session, err := crawler.NewCrawlSessionWithURL("http://example.com/")
	require.NoError(t, err)
	t.Cleanup(session.CancelFunc)
	// the seed and its redirect target are two names for the test server, so
	// every connection goes there and neither needs a lookup or a hosts entry
	session.HttpClient.HTTPClient.Transport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	}
	require.NoError(t, crawler.Do(session, crawler.makeRequest))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"example.com/", "www.example.com/"}, fetched,
		"the seed and the page it redirects to are the two pages -mdp 2 allows")
	require.Contains(t, results, "http://www.example.com/",
		"the page the seed redirects to is still reported")
}

// The seed is not the only visit that can redirect: a page in the middle of the
// crawl can 301 to a trailing slash, and that hop is fetched inside the visit
// that made the request. Spending the budget before the client follows the hop
// keeps that visit from fetching the page the budget no longer covers, so -mdp
// is a cap on the pages fetched and not only on the visits queued.
func TestCrawlMaxDomainPagesStopsTheRedirectingVisit(t *testing.T) {
	var mu sync.Mutex
	var fetched []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched = append(fetched, r.Host+r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "http://www.example.com/home", http.StatusFound)
		case "/home":
			_, _ = fmt.Fprint(w, `<html><body><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a></body></html>`)
		case "/a", "/b":
			// the trailing-slash redirect a static host answers with
			http.Redirect(w, r, r.URL.Path+"/", http.StatusMovedPermanently)
		default:
			_, _ = fmt.Fprintf(w, `<html><body>page %s</body></html>`, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	results := map[string]output.Result{}
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:       3,
		MaxDomainPages: 3,
		FieldScope:     "rdn",
		BodyReadSize:   math.MaxInt,
		Timeout:        5,
		Concurrency:    1,
		Parallelism:    1,
		RateLimit:      150,
		Strategy:       "breadth-first",
		Silent:         true,
		OnResult:       func(r output.Result) { results[r.Request.URL] = r },
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	session, err := crawler.NewCrawlSessionWithURL("http://example.com/start")
	require.NoError(t, err)
	t.Cleanup(session.CancelFunc)
	session.HttpClient.HTTPClient.Transport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	}
	require.NoError(t, crawler.Do(session, crawler.makeRequest))

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, fetched, 3, "-mdp 3 fetches three pages, redirects included: %v", fetched)
	require.Equal(t, []string{"example.com/start", "www.example.com/home"}, fetched[:2],
		"the seed and the page it redirects to come first")
	require.Contains(t, []string{"www.example.com/a", "www.example.com/b"}, fetched[2],
		"the third page is one of the pages /home links to")
	require.NotContains(t, fetched, "www.example.com/a/",
		"the trailing-slash hop is not fetched once the budget is spent")
	require.NotContains(t, fetched, "www.example.com/b/",
		"the trailing-slash hop is not fetched once the budget is spent")
}

// Under -retry 1 and -mdp 2, a 302 whose target responds with 429 must record
// the 429 rather than replaying the original URL into an exhausted CheckRedirect
// budget and recording the 302 as success.
func TestCrawlMaxDomainPagesPreserves429AfterRedirect(t *testing.T) {
	var mu sync.Mutex
	var fetched []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched = append(fetched, r.Host+r.URL.Path)
		mu.Unlock()
		if r.Host == "example.com" && r.URL.Path == "/" {
			http.Redirect(w, r, "http://www.example.com/", http.StatusFound)
			return
		}
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)

	var resultsMu sync.Mutex
	results := map[string]output.Result{}
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:       3,
		MaxDomainPages: 2,
		Retries:        1,
		FieldScope:     "rdn",
		BodyReadSize:   math.MaxInt,
		Timeout:        5,
		Concurrency:    1,
		Parallelism:    1,
		RateLimit:      150,
		Strategy:       "breadth-first",
		Silent:         true,
		OnResult: func(r output.Result) {
			resultsMu.Lock()
			results[r.Request.URL] = r
			resultsMu.Unlock()
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	session, err := crawler.NewCrawlSessionWithURL("http://example.com/")
	require.NoError(t, err)
	t.Cleanup(session.CancelFunc)
	session.HttpClient.HTTPClient.Transport = &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	}
	require.NoError(t, crawler.Do(session, crawler.makeRequest))

	mu.Lock()
	require.Equal(t, []string{"example.com/", "www.example.com/"}, fetched)
	mu.Unlock()

	resultsMu.Lock()
	defer resultsMu.Unlock()
	require.Contains(t, results, "http://example.com/")
	require.NotNil(t, results["http://example.com/"].Response)
	require.Equal(t, http.StatusTooManyRequests, results["http://example.com/"].Response.StatusCode)
	require.Contains(t, results, "http://www.example.com/")
	require.NotNil(t, results["http://www.example.com/"].Response)
	require.Equal(t, http.StatusTooManyRequests, results["http://www.example.com/"].Response.StatusCode)
}
