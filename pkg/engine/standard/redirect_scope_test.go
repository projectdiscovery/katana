package standard

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// newExternalServer starts a server on the IPv6 loopback and returns its base
// URL. The in-scope sites listen on 127.0.0.1, so the two are different hosts
// to the scope check, and neither needs name resolution, which differs between
// operating systems.
func newExternalServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback not available: %v", err)
	}
	server := httptest.NewUnstartedServer(handler)
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return server.URL
}

// crawlWithExternalRedirect crawls a site whose /go page redirects to a second
// host that is out of scope (the IPv6 loopback against the 127.0.0.1 seed) and
// returns the results and the paths the external host was asked for.
func crawlWithExternalRedirect(t *testing.T, displayOutScope bool) (results map[string]output.Result, externalHits []string) {
	t.Helper()
	var mu sync.Mutex
	externalURL := newExternalServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		externalHits = append(externalHits, r.URL.Path)
		mu.Unlock()
		_, _ = fmt.Fprint(w, `<html><body>external <a href="/more">more</a></body></html>`)
	}))

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/go">go</a><a href="/local">local</a></body></html>`)
		case "/go":
			http.Redirect(w, r, externalURL+"/landing", http.StatusFound)
		case "/local":
			_, _ = fmt.Fprint(w, `<html><body>local page</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(site.Close)

	results = map[string]output.Result{}
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:        3,
		FieldScope:      "rdn",
		BodyReadSize:    math.MaxInt,
		Timeout:         5,
		Concurrency:     1,
		Parallelism:     1,
		RateLimit:       150,
		Strategy:        "breadth-first",
		Silent:          true,
		DisplayOutScope: displayOutScope,
		OnResult: func(r output.Result) {
			mu.Lock()
			defer mu.Unlock()
			results[strings.Replace(r.Request.URL, site.URL, "", 1)] = r
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	require.NoError(t, crawler.Crawl(site.URL))
	mu.Lock()
	defer mu.Unlock()
	results["external-url"] = output.Result{Error: externalURL}
	return results, externalHits
}

func TestCrawlDoesNotFollowRedirectsOutOfScope(t *testing.T) {
	results, externalHits := crawlWithExternalRedirect(t, false)

	require.Empty(t, externalHits, "the out-of-scope host must not be requested")
	redirect, ok := results["/go"]
	require.True(t, ok, "the in-scope URL that redirected is still reported")
	require.Equal(t, http.StatusFound, redirect.Response.StatusCode)
	require.NotContains(t, redirect.Response.Body, "external", "the external body is not reported as this URL")
	require.Contains(t, results, "/local", "the rest of the site is still crawled")
	for url := range results {
		require.NotContains(t, url, "/landing")
	}
}

func TestCrawlShowsOutOfScopeRedirectTargetWithDisplayOutScope(t *testing.T) {
	results, externalHits := crawlWithExternalRedirect(t, true)

	require.Empty(t, externalHits, "displaying the target does not request it")
	external := results["external-url"].Error
	found := false
	for url, r := range results {
		if url == external+"/landing" {
			found = true
			require.Equal(t, "out of scope", r.Error)
		}
	}
	require.True(t, found, "the redirect target is listed as out of scope")
}

// TestCrawlListsEveryDistinctRedirectTargetWithDisplayOutScope covers pages
// that redirect to different out-of-scope targets with the same (empty) body.
// The unique-content filter must not hide the second Location.
func TestCrawlListsEveryDistinctRedirectTargetWithDisplayOutScope(t *testing.T) {
	for name, similar := range map[string]bool{"unique filter": false, "page content similarity": true} {
		t.Run(name, func(t *testing.T) { listsEveryDistinctRedirectTarget(t, similar) })
	}
}

const redirectBody = `<html><head><title>Moved</title></head><body><h1>Moved</h1><p>This page has moved to a new location, follow the link to continue to the new page and update any bookmarks you may have saved for it.</p></body></html>`

func listsEveryDistinctRedirectTarget(t *testing.T, pageContentSimilar bool) {
	t.Helper()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<html><body><a href="/a">a</a><a href="/b">b</a></body></html>`)
		case "/a":
			w.Header().Set("Location", "http://[::1]:1/first")
			w.WriteHeader(http.StatusFound)
			_, _ = fmt.Fprint(w, redirectBody)
		case "/b":
			w.Header().Set("Location", "http://[::1]:1/second")
			w.WriteHeader(http.StatusFound)
			_, _ = fmt.Fprint(w, redirectBody)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	var mu sync.Mutex
	out := map[string]string{}
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:           3,
		FieldScope:         "rdn",
		BodyReadSize:       math.MaxInt,
		Timeout:            5,
		Concurrency:        1,
		Parallelism:        1,
		RateLimit:          150,
		Strategy:           "breadth-first",
		Silent:             true,
		DisplayOutScope:    true,
		PageContentSimilar: pageContentSimilar,
		OnResult: func(r output.Result) {
			mu.Lock()
			defer mu.Unlock()
			out[r.Request.URL] = r.Error
		},
	})
	require.NoError(t, err)
	defer func() { _ = options.Close() }()
	crawler, err := New(options)
	require.NoError(t, err)
	defer func() { _ = crawler.Close() }()
	require.NoError(t, crawler.Crawl(site.URL))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, "out of scope", out["http://[::1]:1/first"])
	require.Equal(t, "out of scope", out["http://[::1]:1/second"])
}

// TestCrawlFollowsCrossHostRedirectsWithNoScope pins that -ns still follows a
// redirect to another host.
func TestCrawlFollowsCrossHostRedirectsWithNoScope(t *testing.T) {
	var mu sync.Mutex
	var hits []string
	externalURL := newExternalServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.Path)
		mu.Unlock()
		_, _ = fmt.Fprint(w, `<html><body>external</body></html>`)
	}))
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<html><body><a href="/go">go</a></body></html>`)
			return
		}
		http.Redirect(w, r, externalURL+"/landing", http.StatusFound)
	}))
	defer site.Close()

	var resMu sync.Mutex
	var goResult output.Result
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth: 2, FieldScope: "rdn", NoScope: true, BodyReadSize: math.MaxInt, Timeout: 5,
		Concurrency: 1, Parallelism: 1, RateLimit: 150, Strategy: "breadth-first", Silent: true,
		OnResult: func(r output.Result) {
			if strings.HasSuffix(r.Request.URL, "/go") {
				resMu.Lock()
				goResult = r
				resMu.Unlock()
			}
		},
	})
	require.NoError(t, err)
	defer func() { _ = options.Close() }()
	crawler, err := New(options)
	require.NoError(t, err)
	defer func() { _ = crawler.Close() }()
	require.NoError(t, crawler.Crawl(site.URL))

	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, hits, "/landing")
	resMu.Lock()
	defer resMu.Unlock()
	require.NotNil(t, goResult.Response)
	require.Equal(t, http.StatusOK, goResult.Response.StatusCode)
	require.Contains(t, goResult.Response.Body, "external")
}

// TestCrawlKeepsRelativeRedirectTargetsFromDifferentPaths covers two pages
// that redirect to the same relative Location, which resolves to a different
// URL for each. A -cos rule rejects both targets, so neither redirect is
// followed, and both targets must be listed with -display-out-scope.
func TestCrawlKeepsRelativeRedirectTargetsFromDifferentPaths(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<html><body><a href="/x/a">a</a><a href="/y/b">b</a></body></html>`)
		case "/x/a", "/y/b":
			w.Header().Set("Location", "landing")
			w.WriteHeader(http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer site.Close()

	var mu sync.Mutex
	out := map[string]string{}
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth: 3, FieldScope: "rdn", BodyReadSize: math.MaxInt, Timeout: 5,
		Concurrency: 1, Parallelism: 1, RateLimit: 150, Strategy: "breadth-first",
		Silent: true, DisplayOutScope: true, OutOfScope: []string{"landing"},
		OnResult: func(r output.Result) {
			mu.Lock()
			defer mu.Unlock()
			out[strings.TrimPrefix(r.Request.URL, site.URL)] = r.Error
		},
	})
	require.NoError(t, err)
	defer func() { _ = options.Close() }()
	crawler, err := New(options)
	require.NoError(t, err)
	defer func() { _ = crawler.Close() }()
	require.NoError(t, crawler.Crawl(site.URL))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, "out of scope", out["/x/landing"], "results: %v", out)
	require.Equal(t, "out of scope", out["/y/landing"], "results: %v", out)
}
