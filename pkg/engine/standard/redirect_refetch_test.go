package standard

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

type redirectCrawl struct {
	hits     map[string]int
	reported map[string]output.Result
}

// crawlRedirects crawls a server whose /old redirects to location, and whose
// target page links to deeper.
func crawlRedirects(t *testing.T, location string, mutate func(*types.Options)) redirectCrawl {
	t.Helper()
	var mu sync.Mutex
	out := redirectCrawl{hits: map[string]int{}, reported: map[string]output.Result{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		out.hits[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/old">old</a></body></html>`)
		case "/old":
			http.Redirect(w, r, location, http.StatusFound)
		case "/a/b/page":
			w.Header().Set("X-Target", "yes")
			_, _ = fmt.Fprint(w, `<html><body>target page</body></html>`)
		case "/new/":
			w.Header().Set("X-Target", "yes")
			_, _ = fmt.Fprint(w, `<html><body><a href="deeper">deeper</a></body></html>`)
		default:
			_, _ = fmt.Fprintf(w, `<html><body>%s</body></html>`, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	opts := &types.Options{
		MaxDepth:     3,
		FieldScope:   "rdn",
		BodyReadSize: math.MaxInt,
		Timeout:      1,
		Retries:      1,
		Concurrency:  2,
		Parallelism:  2,
		RateLimit:    150,
		Strategy:     "breadth-first",
		Silent:       true,
		OnResult: func(r output.Result) {
			mu.Lock()
			defer mu.Unlock()
			out.reported[r.Request.URL] = r
		},
	}
	if mutate != nil {
		mutate(opts)
	}
	options, err := types.NewCrawlerOptions(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	reported := map[string]output.Result{}
	for k, v := range out.reported {
		reported[k[len(srv.URL):]] = v
	}
	hits := map[string]int{}
	for k, v := range out.hits {
		hits[k] = v
	}
	return redirectCrawl{hits: hits, reported: reported}
}

// The client follows a redirect itself, so the target must not be requested a
// second time because its Location header was also queued. The target is
// reported with the response the client followed to, so status and header
// filters see it like any other result.
func TestCrawlFetchesRedirectTargetOnce(t *testing.T) {
	got := crawlRedirects(t, "/new/", nil)

	require.Equal(t, 1, got.hits["/new/"], "the redirect target is requested once")
	require.Equal(t, 1, got.hits["/new/deeper"], "and what it links to is still crawled")

	target, ok := got.reported["/new/"]
	require.True(t, ok, "the target is reported")
	require.NotNil(t, target.Response)
	require.Equal(t, http.StatusOK, target.Response.StatusCode)
	require.Equal(t, "yes", target.Response.Headers["X-Target"])
	require.Contains(t, target.Response.Body, "deeper")
}

func TestCrawlRedirectTargetWithFragmentIsFetchedOnce(t *testing.T) {
	got := crawlRedirects(t, "/new/#section", nil)
	require.Equal(t, 1, got.hits["/new/"])
}

func TestCrawlRedirectTargetKeepsPathClimb(t *testing.T) {
	got := crawlRedirects(t, "/a/b/page", func(o *types.Options) { o.PathClimb = true })
	require.Equal(t, 1, got.hits["/a/b/page"])
	require.Equal(t, 1, got.hits["/a/b"], "parent paths of the target are still climbed")
	require.Equal(t, 1, got.hits["/a"])
}

func TestCrawlRedirectTargetPathClimbRespectsMaxDepth(t *testing.T) {
	got := crawlRedirects(t, "/a/b/page", func(o *types.Options) {
		o.PathClimb = true
		o.MaxDepth = 1
	})
	require.Equal(t, 1, got.hits["/a/b/page"])
	require.Zero(t, got.hits["/a/b"], "redirect target exceeds MaxDepth, so parents must not be climbed")
	require.Zero(t, got.hits["/a"])
}

func TestCrawlOutOfScopeOriginStillReportsInScopeRedirectTarget(t *testing.T) {
	var mu sync.Mutex
	reported := map[string]output.Result{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			http.Redirect(w, r, "/new/", http.StatusFound)
			return
		}
		_, _ = fmt.Fprint(w, `<html><body>in scope target</body></html>`)
	}))
	defer srv.Close()

	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:     2,
		FieldScope:   "rdn",
		Scope:        []string{`/new/`},
		BodyReadSize: math.MaxInt,
		Timeout:      1,
		Retries:      1,
		Concurrency:  1,
		Parallelism:  1,
		RateLimit:    150,
		Strategy:     "breadth-first",
		Silent:       true,
		OnResult: func(r output.Result) {
			mu.Lock()
			defer mu.Unlock()
			reported[r.Request.URL[len(srv.URL):]] = r
		},
	})
	require.NoError(t, err)
	defer func() { _ = options.Close() }()
	crawler, err := New(options)
	require.NoError(t, err)
	defer func() { _ = crawler.Close() }()
	require.NoError(t, crawler.Crawl(srv.URL+"/old"))

	mu.Lock()
	defer mu.Unlock()
	_, ok := reported["/new/"]
	require.True(t, ok, "in-scope redirect target must be reported even when origin is out of scope")
	_, originReported := reported["/old"]
	require.False(t, originReported, "out-of-scope origin must remain excluded")
}
