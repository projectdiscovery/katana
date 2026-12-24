package files

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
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
