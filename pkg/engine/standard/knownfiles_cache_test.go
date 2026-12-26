package standard

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestASeedListReadsEachKnownFileOnce(t *testing.T) {
	var mu sync.Mutex
	counts := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /private\n"))
		case "/sitemap.xml":
			_, _ = w.Write([]byte(`<urlset><url><loc>` + "http://" + r.Host + `/from-sitemap</loc></url></urlset>`))
		default:
			_, _ = w.Write([]byte("<html><body>ok</body></html>"))
		}
	}))
	defer srv.Close()

	crawler := newTestCrawler(t, "robotstxt,sitemapxml", nil)
	t.Cleanup(func() { _ = crawler.Close() })

	for i := 0; i < 5; i++ {
		require.NoError(t, crawler.Crawl(fmt.Sprintf("%s/seed-%d", srv.URL, i)))
	}
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, counts["/robots.txt"], "robots.txt must be fetched once across a seed list")
	require.Equal(t, 1, counts["/sitemap.xml"], "sitemap.xml must be fetched once across a seed list")
}
