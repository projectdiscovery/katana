package standard

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// A seed list of many URLs on one host is the normal way to run katana, and
// robots.txt, the sitemap and llms.txt are the same file for every one of them:
// the crawl reads each once for the host instead of once per seed.
func TestASeedListReadsEachKnownFileOnce(t *testing.T) {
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
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>http://%s/from-sitemap</loc></url></urlset>`, r.Host)
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, "<html><body><a href=\"/next\">next</a></body></html>")
		}
	}))
	t.Cleanup(srv.Close)

	crawler, closeCrawler := newKnownFilesCrawler(t, "robotstxt,sitemapxml", nil)
	defer closeCrawler()

	// the CLI reads its input list and crawls each seed with the same engine
	for i := 0; i < 5; i++ {
		require.NoError(t, crawler.Crawl(fmt.Sprintf("%s/seed-%d", srv.URL, i)))
	}

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, counts["/robots.txt"], "robots.txt was fetched once per seed")
	require.Equal(t, 1, counts["/sitemap.xml"], "sitemap.xml was fetched once per seed")
}
