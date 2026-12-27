package files

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// aKnownFileServer answers the known files of one origin and counts how often
// each one is asked for
func aKnownFileServer(t *testing.T) (*httptest.Server, func(string) int) {
	t.Helper()
	var mu sync.Mutex
	counts := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = fmt.Fprint(w, "User-agent: *\nDisallow: /private/\n")
		case "/sitemap.xml":
			w.Header().Set("Content-Type", "application/xml")
			_, _ = fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>`+srvURL(r)+`/from-sitemap</loc></url></urlset>`)
		case "/llms.txt":
			_, _ = fmt.Fprint(w, "# llms\n\n- [a](/from-llms)\n")
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, "<html><body>page</body></html>")
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return counts[path]
	}
}

func srvURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// A seed list is usually many URLs on one host, and robots.txt, the sitemap and
// llms.txt are the same for all of them: the crawl reads each of them once
// instead of once per seed.
func TestOneOriginReadsEachKnownFileOnce(t *testing.T) {
	srv, count := aKnownFileServer(t)
	knownFiles := New(retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), "robotstxt,sitemapxml,llmstxt")

	for i := 0; i < 5; i++ {
		_, err := knownFiles.RequestWithContext(context.Background(), fmt.Sprintf("%s/seed-%d", srv.URL, i))
		require.NoError(t, err)
	}

	require.Equal(t, 1, count("/robots.txt"), "robots.txt was read once per seed")
	require.Equal(t, 1, count("/sitemap.xml"), "sitemap.xml was read once per seed")
	require.Equal(t, 1, count("/llms.txt"), "llms.txt was read once per seed")
}

// The cache is per origin: two hosts that both serve a robots.txt each give the
// crawl their own.
func TestAnotherOriginIsReadAgain(t *testing.T) {
	first, firstCount := aKnownFileServer(t)
	second, secondCount := aKnownFileServer(t)
	knownFiles := New(retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), "robotstxt")

	for _, seed := range []string{first.URL + "/a", first.URL + "/b", second.URL + "/a"} {
		_, err := knownFiles.RequestWithContext(context.Background(), seed)
		require.NoError(t, err)
	}

	require.Equal(t, 1, firstCount("/robots.txt"))
	require.Equal(t, 1, secondCount("/robots.txt"), "the second host was served the first host's robots.txt")
}

// A host that has no robots.txt is not asked again for every seed either.
func TestAMissingKnownFileIsNotAskedForAgain(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	knownFiles := New(retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), "robotstxt")
	for i := 0; i < 3; i++ {
		navigationRequests, err := knownFiles.RequestWithContext(context.Background(), fmt.Sprintf("%s/seed-%d", srv.URL, i))
		require.NoError(t, err)
		require.Empty(t, navigationRequests)
	}

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, requests)
}

// A host that is throttling or briefly down when the first seed reads its
// robots.txt has said nothing about the file: a later seed reads it again, and
// gets its directives once the host answers.
func TestAThrottledKnownFileIsReadAgainByTheNextSeed(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 1 {
					w.WriteHeader(status)
					return
				}
				_, _ = fmt.Fprint(w, "User-agent: *\nDisallow: /private/\n")
			}))
			t.Cleanup(srv.Close)

			options := retryablehttp.DefaultOptionsSingle
			options.RetryMax = 0
			knownFiles := New(retryablehttp.NewClient(options), "robotstxt")
			first, err := knownFiles.RequestWithContext(context.Background(), srv.URL+"/seed-0")
			require.NoError(t, err)
			require.Empty(t, first)

			second, err := knownFiles.RequestWithContext(context.Background(), srv.URL+"/seed-1")
			require.NoError(t, err)
			require.EqualValues(t, 2, requests.Load(), "the throttled robots.txt was served from the cache")
			require.NotEmpty(t, second, "the next seed lost robots.txt after the host recovered")
		})
	}
}

// The cache is bounded: past its byte budget a file is read for the seed that
// asked for it and not kept, so a seed list of large sitemaps cannot grow the
// crawl's memory with the number of hosts it names.
func TestTheCacheStopsAtItsByteBudget(t *testing.T) {
	cache := newBodyCache()
	big := &knownFile{status: 200, body: make([]byte, maxCachedKnownFileBytes+1)}
	cache.put("https://large.test/robots.txt", big)

	_, ok := cache.get("https://large.test/robots.txt")
	require.False(t, ok, "an over-budget file was kept")

	small := &knownFile{status: 200, body: []byte("User-agent: *\n")}
	cache.put("https://small.test/robots.txt", small)
	kept, ok := cache.get("https://small.test/robots.txt")
	require.True(t, ok)
	require.Equal(t, small.body, kept.body)
}

// The cache is bounded in entries too, so a seed list of thousands of hosts
// does not keep a map that grows without limit.
func TestTheCacheStopsAtItsEntryBudget(t *testing.T) {
	cache := newBodyCache()
	for i := 0; i < maxCachedKnownFiles+1; i++ {
		cache.put(fmt.Sprintf("https://host-%d.test/robots.txt", i), &knownFile{status: 200, body: []byte("x")})
	}

	_, ok := cache.get(fmt.Sprintf("https://host-%d.test/robots.txt", maxCachedKnownFiles))
	require.False(t, ok, "the cache kept an entry past its bound")
}

// A file the cache already holds comes back without a request, and without an
// error: the crawl's cancel still has to reach the seed that asked for it.
func TestAKnownFileFromTheCacheHonoursACanceledContext(t *testing.T) {
	srv, _ := aKnownFileServer(t)
	knownFiles := New(retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), "llmstxt")

	_, err := knownFiles.RequestWithContext(context.Background(), srv.URL+"/seed-a")
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = knownFiles.RequestWithContext(ctx, srv.URL+"/seed-b")
	require.ErrorIs(t, err, context.Canceled)
}
