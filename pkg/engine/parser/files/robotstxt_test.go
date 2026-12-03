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

func TestRobotsTxtParseReader(t *testing.T) {
	requests := []string{}
	crawler := &robotsTxtCrawler{}

	content := `User-agent: *
Disallow: /test/misc/known-files/robots.txt.found

User-agent: *
Disallow: /test/includes/

# User-agent: Googlebot
# Allow: /random/

Sitemap: https://example.com/sitemap.xml`
	parsed, err := urlutil.Parse("http://localhost/robots.txt")
	require.Nil(t, err)
	navigationRequests, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}})
	require.Nil(t, err)

	for _, navReq := range navigationRequests {
		requests = append(requests, navReq.URL)
	}
	require.ElementsMatch(t, requests, []string{
		"http://localhost/test/includes/",
		"http://localhost/test/misc/known-files/robots.txt.found",
	}, "could not get correct elements")
}

// The whitespace after the colon is optional in robots.txt: "Disallow:/path"
// is a valid directive and must not be skipped.
func TestRobotsTxtParseReaderOptionalSpace(t *testing.T) {
	crawler := &robotsTxtCrawler{}

	content := `User-agent: *
Disallow:/test/no-space.found
Allow:	/test/tab-indented.found
Disallow: /with-space.found
` + "Disallow:\nDisallow: \nAllow:\t"

	parsed, err := urlutil.Parse("http://localhost/robots.txt")
	require.Nil(t, err)
	navigationRequests, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}})
	require.Nil(t, err)

	requests := []string{}
	for _, navReq := range navigationRequests {
		requests = append(requests, navReq.URL)
	}
	require.ElementsMatch(t, requests, []string{
		"http://localhost/test/no-space.found",
		"http://localhost/test/tab-indented.found",
		"http://localhost/with-space.found",
	}, "could not get correct elements")
}

// TestRobotsTxtFollowsSitemapDirective checks that Sitemap: directives in
// robots.txt are fetched and parsed, and their URLs join the crawl queue.
func TestRobotsTxtFollowsSitemapDirective(t *testing.T) {
	var base string
	mux := http.NewServeMux()
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "User-agent: *\nDisallow: /admin\nSitemap: %s/custom-sitemap.xml\n", base)
	})
	mux.HandleFunc("/custom-sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>%s/hidden-one</loc></url>
<url><loc>%s/hidden-two</loc></url>
</urlset>`, base, base)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base = srv.URL

	client := retryablehttp.NewWithHTTPClient(srv.Client(), retryablehttp.DefaultOptionsSpraying)
	crawler := &robotsTxtCrawler{httpclient: client}
	navigationRequests, err := crawler.Visit(context.Background(), srv.URL)
	require.Nil(t, err)
	requests := []string{}
	for _, navReq := range navigationRequests {
		requests = append(requests, navReq.URL)
	}
	require.ElementsMatch(t, requests, []string{
		srv.URL + "/admin",
		srv.URL + "/hidden-one",
		srv.URL + "/hidden-two",
	}, "robots.txt sitemap URLs should be queued")
}
