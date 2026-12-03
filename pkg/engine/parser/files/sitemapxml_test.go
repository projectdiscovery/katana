package files

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	retryablehttp "github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

func TestSitemapXmlParseReader(t *testing.T) {
	crawler := &sitemapXmlCrawler{}

	content := `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url>
  	<loc>
		http://security-crawl-maze.app/test/misc/known-files/sitemap.xml.found
	</loc>
	<lastmod>2019-06-19T12:00:00+00:00</lastmod>
</url>
</urlset>`
	parsed, err := urlutil.Parse("http://security-crawl-maze.app/sitemap.xml")
	require.Nil(t, err)
	navigationRequests, nested, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}})
	require.Nil(t, err)
	require.Empty(t, nested, "urlset must not report nested sitemaps")
	requests := []string{}
	for _, navReq := range navigationRequests {
		requests = append(requests, navReq.URL)
	}
	require.ElementsMatch(t, requests, []string{
		"http://security-crawl-maze.app/test/misc/known-files/sitemap.xml.found",
	}, "could not get correct elements")
}

func TestSitemapXmlParseReaderIndex(t *testing.T) {
	crawler := &sitemapXmlCrawler{}

	content := `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap>
  	<loc>
		http://security-crawl-maze.app/sitemap-1.xml
	</loc>
</sitemap>
</sitemapindex>`
	parsed, err := urlutil.Parse("http://security-crawl-maze.app/sitemap.xml")
	require.Nil(t, err)
	navigationRequests, nested, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}})
	require.Nil(t, err)
	// nested sitemaps are not crawl targets: they are fetched and parsed
	require.Empty(t, navigationRequests, "nested sitemaps must not be emitted as crawl targets")
	require.Equal(t, []string{"http://security-crawl-maze.app/sitemap-1.xml"}, nested, "could not get nested sitemap locations")
}

// TestSitemapXmlNestedRecursion checks that a sitemap index is followed into
// its nested sitemaps, whose URLs join the crawl queue, and that a nested
// sitemap referencing the root does not loop forever.
func TestSitemapXmlNestedRecursion(t *testing.T) {
	var base string
	mux := http.NewServeMux()
	mux.HandleFunc("/sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap><loc>%s/sitemap-1.xml</loc></sitemap>
</sitemapindex>`, base)
	})
	mux.HandleFunc("/sitemap-1.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>%s/one</loc></url>
<url><loc>%s/two</loc></url>
</urlset>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap><loc>%s/sitemap.xml</loc></sitemap>
</sitemapindex>`, base, base, base)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base = srv.URL

	client := retryablehttp.NewWithHTTPClient(srv.Client(), retryablehttp.DefaultOptionsSpraying)
	crawler := &sitemapXmlCrawler{httpclient: client}
	navigationRequests, err := crawler.Visit(context.Background(), srv.URL)
	require.Nil(t, err)
	requests := []string{}
	for _, navReq := range navigationRequests {
		requests = append(requests, navReq.URL)
	}
	require.ElementsMatch(t, requests, []string{srv.URL + "/one", srv.URL + "/two"}, "nested sitemap URLs should be queued")
}
