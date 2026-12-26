package files

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestKnownFilesCachesPerOriginIncludingErrors(t *testing.T) {
	var mu sync.Mutex
	counts := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /secret\n"))
		case "/sitemap.xml":
			http.Error(w, "rate limited", http.StatusTooManyRequests)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 10 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	kf := New(client, "robotstxt,sitemapxml")
	for i := 0; i < 5; i++ {
		reqs, err := kf.RequestWithContext(context.Background(), fmt.Sprintf("%s/seed-%d", srv.URL, i))
		require.NoError(t, err)
		require.NotEmpty(t, reqs)
	}

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, counts["/robots.txt"], "robots.txt must be fetched once per origin")
	require.Equal(t, 1, counts["/sitemap.xml"], "429 sitemap.xml must be cached once per origin")
	require.Equal(t, 1, counts["/.git/index"], "404 .git/index must be cached once per origin")
	require.Equal(t, 1, counts["/.DS_Store"], "404 .DS_Store must be cached once per origin")
	require.Equal(t, 1, counts["/llms.txt"], "404 llms.txt must be cached once per origin")
}

func TestKnownFilesCacheRespectsBoundAndCoalescesConcurrentSeeds(t *testing.T) {
	c := newResponseCache(2)
	for i := 0; i < 5; i++ {
		c.put(&cachedResponse{key: fmt.Sprintf("http://h%d/robots.txt\x00", i), statusCode: 200, header: http.Header{}})
	}
	require.Equal(t, 2, c.order.Len(), "cache must stay bounded to maxEntries")
	_, okOld := c.get("http://h0/robots.txt\x00")
	_, okNew := c.get("http://h4/robots.txt\x00")
	require.False(t, okOld)
	require.True(t, okNew)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(40 * time.Millisecond)
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin\n"))
	}))
	defer srv.Close()

	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 10 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	kf := New(client, "robotstxt")
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			_, err := kf.RequestWithContext(context.Background(), fmt.Sprintf("%s/s-%d", srv.URL, id))
			require.NoError(t, err)
		}(i)
	}
	wg.Wait()
	require.Equal(t, int32(1), hits.Load(), "concurrent seeds on one origin must coalesce to one fetch")
}

func TestKnownFilesCacheTotalByteBudgetAndCompleteness(t *testing.T) {
	c := newResponseCache(100)
	c.maxBytes = 10
	c.put(&cachedResponse{key: "a", body: make([]byte, 6), complete: true})
	c.put(&cachedResponse{key: "b", body: make([]byte, 6), complete: true})
	require.Equal(t, 1, c.order.Len(), "total byte budget must evict LRU entry")
	require.Equal(t, int64(6), c.bytes)
	_, okA := c.get("a")
	_, okB := c.get("b")
	require.False(t, okA)
	require.True(t, okB)

	// Incomplete prefix may satisfy a smaller/equal request, never a larger one.
	c.put(&cachedResponse{key: "p", body: []byte("012345"), complete: false})
	_, okSmall := c.getForSize("p", 6)
	_, okLarge := c.getForSize("p", 10)
	require.True(t, okSmall)
	require.False(t, okLarge)

	// Complete entry must not be overwritten by a shorter incomplete prefix.
	c.put(&cachedResponse{key: "p", body: []byte("0123456789"), complete: true})
	c.put(&cachedResponse{key: "p", body: []byte("0123"), complete: false})
	got, ok := c.get("p")
	require.True(t, ok)
	require.True(t, got.complete)
	require.Len(t, got.body, 10)
}

func TestKnownFilesCacheChecksCanceledContextAndPreservesNon2xxBody(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /ok\n"))
		case "/sitemap.xml":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`<?xml version="1.0"?><urlset><url><loc>http://` + r.Host + `/from-429</loc></url></urlset>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 5 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	kf := New(client, "robotstxt,sitemapxml")

	reqs, err := kf.RequestWithContext(context.Background(), srv.URL+"/seed")
	require.NoError(t, err)
	found429 := false
	for _, rq := range reqs {
		if rq.URL == srv.URL+"/from-429" {
			found429 = true
		}
	}
	require.True(t, found429, "bounded 429 sitemap body must still be parsed")

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = kf.RequestWithContext(canceled, srv.URL+"/seed2")
	require.ErrorIs(t, err, context.Canceled, "already-canceled context must error even on cached origin")
}

func TestKnownFilesCacheSharesOrdinaryFailuresWithoutSerialRetries(t *testing.T) {
	var hits atomic.Int32
	var kf *KnownFiles
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			kf.cache.mu.Lock()
			ready := false
			for _, c := range kf.cache.inflight {
				if c.waiters >= 4 {
					ready = true
				}
			}
			kf.cache.mu.Unlock()
			if ready {
				break
			}
			time.Sleep(time.Millisecond)
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, _, err := hj.Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer srv.Close()

	opts := retryablehttp.DefaultOptionsSpraying
	opts.RetryMax = 0
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 5 * time.Second}, opts)
	kf = New(client, "robotstxt")

	var wg sync.WaitGroup
	errs := make([]error, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = kf.RequestWithContext(context.Background(), fmt.Sprintf("%s/f-%d", srv.URL, idx))
		}(i)
	}
	wg.Wait()
	require.Equal(t, int32(1), hits.Load(), "ordinary fetch failure must be shared with concurrent waiters")
	for _, err := range errs {
		require.Error(t, err)
	}
}

func TestFetchRootFilePropagatesBeforeFetchErrorAndSitemapUnmarks(t *testing.T) {
	limitErr := errors.New("budget exceeded")
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 2 * time.Second}, retryablehttp.DefaultOptionsSingle)
	ctx := withResponseCache(context.Background(), newResponseCache(4))
	_, err := fetchRootFileWithLimit(ctx, client, nil, "http://127.0.0.1:1", "/.DS_Store", 1024, func(context.Context) error {
		return limitErr
	})
	require.ErrorIs(t, err, limitErr, "beforeFetch error must not be suppressed")

	ctxSM := withFetchedSitemaps(withResponseCache(context.Background(), newResponseCache(4)))
	sm := &sitemapXmlCrawler{httpclient: client}
	_, err = sm.crawlWithLimit(ctxSM, "http://127.0.0.1:1/sitemap.xml", "127.0.0.1", 0, func(context.Context) error {
		return limitErr
	})
	require.ErrorIs(t, err, limitErr)
	require.Nil(t, fetchedSitemap(ctxSM, "http://127.0.0.1:1/sitemap.xml"), "rejected sitemap must not remain marked fetched")
}

func TestKnownFilesCacheSeparatesRedirectScopeIdentity(t *testing.T) {
	ctxA := withRedirectScope(context.Background(), func(*url.URL, string) bool { return false }, "alpha.com")
	ctxB := withRedirectScope(context.Background(), func(*url.URL, string) bool { return true }, "beta.com")
	req, err := retryablehttp.NewRequestWithContext(context.Background(), http.MethodGet, "https://shared.example/sitemap.xml", nil)
	require.NoError(t, err)
	require.NotEqual(t, requestCacheKey(ctxA, req), requestCacheKey(ctxB, req), "cache keys must separate distinct redirect-scope roots")
}

func TestPrefixErrReadCloserPreservesPartialReadBeforeError(t *testing.T) {
	p := &prefixErrReadCloser{
		prefix: bytes.NewReader([]byte("http://a.test/one\nhttp://a.test/two\nhttp://a.test/thr")),
		err:    errors.New("connection reset"),
	}
	sm, err := parseReader(p)
	require.NoError(t, err)
	require.Len(t, sm.URLs, 2)
	require.Equal(t, "http://a.test/two", sm.URLs[1].Loc)
}

func TestRobotsTxtNoExtraLookAheadWait(t *testing.T) {
	const sizeLimit = 64
	payload := append([]byte("Disallow: /ok\n"), bytes.Repeat([]byte("a"), sizeLimit+1-len("Disallow: /ok\n"))...)
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-stop:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(stop)
		srv.Close()
	}()

	opts := retryablehttp.DefaultOptionsSingle
	opts.RetryMax = 0
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 3 * time.Second}, opts)
	rc := &robotsTxtCrawler{httpclient: client, maxBodySize: sizeLimit}
	cache := newResponseCache(4)
	ctx := withResponseCache(context.Background(), cache)

	start := time.Now()
	reqs, err := rc.Visit(ctx, srv.URL)
	elapsed := time.Since(start)
	require.NoError(t, err)
	require.Less(t, elapsed, 1500*time.Millisecond, "robots.txt must not block waiting for a second look-ahead byte")
	require.Len(t, reqs, 1)
	require.Contains(t, reqs[0].URL, "/ok")

	// Verify the cached entry is marked incomplete since no EOF was observed.
	cache.mu.Lock()
	defer cache.mu.Unlock()
	require.Len(t, cache.entries, 1)
	for _, elem := range cache.entries {
		require.False(t, elem.Value.(*cachedResponse).complete)
	}
}
