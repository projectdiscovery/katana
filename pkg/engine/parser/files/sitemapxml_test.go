package files

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestSitemapXmlParseReader(t *testing.T) {
	content := `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap>
  	<loc>
		http://security-crawl-maze.app/test/misc/known-files/sitemap.xml.found
	</loc>
	<lastmod>2019-06-19T12:00:00+00:00</lastmod>
</sitemap>
</sitemapindex>`
	sitemap, err := parseReader(strings.NewReader(content))
	require.Nil(t, err)
	require.Len(t, sitemap.Sitemap, 1)
	require.Equal(t, "http://security-crawl-maze.app/test/misc/known-files/sitemap.xml.found", strings.TrimSpace(sitemap.Sitemap[0].Loc))
}

// A sitemap index file references nested sitemaps; those must be fetched
// and parsed recursively so their URLs are discovered too.
func TestSitemapXmlCrawlerNestedSitemaps(t *testing.T) {
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sitemap.xml":
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap><loc>%s/sitemap-1.xml</loc></sitemap>
</sitemapindex>`, ts.URL)
		case "/sitemap-1.xml":
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>%s/page1</loc></url>
<url><loc>%s/page2</loc></url>
</urlset>`, ts.URL, ts.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	requests, err := New(client, "sitemapxml").RequestWithContext(context.Background(), ts.URL)
	require.Nil(t, err)

	requestsURLs := []string{}
	for _, navReq := range requests {
		requestsURLs = append(requestsURLs, navReq.URL)
	}
	require.ElementsMatch(t, []string{ts.URL + "/page1", ts.URL + "/page2"}, requestsURLs, "could not get correct elements")
}
