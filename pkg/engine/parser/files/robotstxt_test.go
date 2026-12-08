package files

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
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

// robots.txt can declare sitemap locations via "Sitemap:" directives; those
// sitemaps must be fetched and parsed so their URLs are discovered too.
func TestRobotsTxtSitemapDirective(t *testing.T) {
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = fmt.Fprintf(w, "User-agent: *\nDisallow: /admin\nSitemap: %s/custom-sitemap.xml\n", ts.URL)
		case "/custom-sitemap.xml":
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>%s/hidden-page</loc></url>
</urlset>`, ts.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	requests, err := New(client, "robotstxt").RequestWithContext(context.Background(), ts.URL)
	require.Nil(t, err)

	requestsURLs := []string{}
	for _, navReq := range requests {
		requestsURLs = append(requestsURLs, navReq.URL)
	}
	require.ElementsMatch(t, []string{ts.URL + "/admin", ts.URL + "/hidden-page"}, requestsURLs, "could not get correct elements")
}

// Sitemaps declared in robots.txt, and their redirects, must not be requested
// outside the crawl scope.
func TestRobotsTxtSitemapDirectiveOutOfScope(t *testing.T) {
	var requested atomic.Bool
	outside := newOutOfScopeServer(t, &requested)

	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = fmt.Fprintf(w, "User-agent: *\nDisallow: /admin\nSitemap: %s/outside.xml\nSitemap: %s/redirect.xml\n", outside.URL, ts.URL)
		case "/redirect.xml":
			http.Redirect(w, r, outside.URL+"/outside.xml", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	var roots []string
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	requests, err := New(client, "robotstxt", hostScope(t, ts, &roots)).RequestWithContext(context.Background(), ts.URL)
	require.Nil(t, err)

	requestsURLs := []string{}
	for _, navReq := range requests {
		requestsURLs = append(requestsURLs, navReq.URL)
	}
	require.ElementsMatch(t, []string{ts.URL + "/admin"}, requestsURLs, "could not get correct elements")
	require.False(t, requested.Load(), "out of scope sitemap was requested")
	require.NotEmpty(t, roots)
	for _, root := range roots {
		require.Equal(t, "127.0.0.1", root)
	}
}

// Fields that are not directives are ignored even when their name starts
// with a directive name, as in "Allowance" (RFC 9309: unmatched fields
// must be ignored).
func TestRobotsTxtParseReaderIgnoresUnknownAllowPrefix(t *testing.T) {
	crawler := &robotsTxtCrawler{}

	content := `User-agent: *
Allowance: /test/not-a-directive.found
Allow: /test/real.found`
	parsed, err := urlutil.Parse("http://localhost/robots.txt")
	require.Nil(t, err)
	navigationRequests, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}})
	require.Nil(t, err)

	requests := []string{}
	for _, navReq := range navigationRequests {
		requests = append(requests, navReq.URL)
	}
	require.Equal(t, []string{"http://localhost/test/real.found"}, requests, "an unknown field is not an allow directive")
}

func TestRobotsTxtParseReaderPatterns(t *testing.T) {
	crawler := &robotsTxtCrawler{}
	content := `User-agent: *
Disallow: /search*
Disallow: /admin/*
Disallow: /*.json$
Allow: /public$
Disallow: /tmp # staging only
Disallow: # nothing
Disallow: /plain/
`
	parsed, err := urlutil.Parse("http://localhost/robots.txt")
	require.NoError(t, err)
	navigationRequests, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}})
	require.NoError(t, err)

	var got []string
	for _, navReq := range navigationRequests {
		got = append(got, navReq.URL)
	}
	require.Equal(t, []string{
		"http://localhost/search",
		"http://localhost/admin/",
		"http://localhost/",
		"http://localhost/public",
		"http://localhost/tmp",
		"http://localhost/plain/",
	}, got)
}
