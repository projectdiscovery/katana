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
	navigationRequests, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}}, maxRobotsSize)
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
	navigationRequests, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}}, maxRobotsSize)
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
	navigationRequests, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}}, maxRobotsSize)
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
	navigationRequests, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}}, maxRobotsSize)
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

func visitRobots(t *testing.T, handler http.HandlerFunc) []string {
	t.Helper()
	return visitRobotsWithBodyLimit(t, handler, 0)
}

// visitRobotsWithBodyLimit is visitRobots with -max-response-size set.
func visitRobotsWithBodyLimit(t *testing.T, handler http.HandlerFunc, maxBodySize int) []string {
	t.Helper()
	ts := httptest.NewServer(handler)
	defer ts.Close()
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	known := New(client, "robotstxt")
	known.SetMaxBodySize(maxBodySize)
	requests, err := known.RequestWithContext(context.Background(), ts.URL)
	require.NoError(t, err)
	var urls []string
	for _, r := range requests {
		urls = append(urls, r.URL)
	}
	return urls
}

// A long line must not end the parsing: the directives after it still count.
func TestRobotsTxtLongLineKeepsLaterDirectives(t *testing.T) {
	urls := visitRobots(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "Disallow: /before\nX-Note: %s\nDisallow: /after\nSitemap: %s/sm.xml\n", strings.Repeat("a", 100<<10), "http://"+r.Host)
	})
	require.Contains(t, strings.Join(urls, " "), "/before")
	require.Contains(t, strings.Join(urls, " "), "/after")
}

// robots.txt is read up to a size cap, not without limit.
func TestRobotsTxtBodyIsCapped(t *testing.T) {
	urls := visitRobots(t, func(w http.ResponseWriter, r *http.Request) {
		line := "Disallow: /a\n"
		for written := 0; written < 8<<20; written += len(line) {
			if _, err := fmt.Fprint(w, line); err != nil {
				return
			}
		}
	})
	require.NotEmpty(t, urls)
	require.LessOrEqual(t, len(urls), (maxRobotsSize/len("Disallow: /a\n"))+1)
}

// The body of an error response is not a robots.txt.
func TestRobotsTxtIgnoresErrorResponses(t *testing.T) {
	urls := visitRobots(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprint(w, "Disallow: /from-the-error-page\n")
	})
	require.Empty(t, urls)
}

// robotsPadding returns comment lines that are exactly n bytes long.
func robotsPadding(n int) string {
	var b strings.Builder
	for n > 0 {
		line := n
		if line > 1000 {
			line = 1000
			if n-line < 2 {
				line = n - 2
			}
		}
		b.WriteString("#" + strings.Repeat("x", line-2) + "\n")
		n -= line
	}
	return b.String()
}

// A directive cut by the size cap is not a directive: "Disallow: /abcdef" cut
// to "Disallow: /a" must not report /a.
func TestRobotsTxtDirectiveCutByCapIsDropped(t *testing.T) {
	urls := visitRobots(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, robotsPadding(maxRobotsSize-12)+"Disallow: /abcdef\nDisallow: /later\n")
	})
	require.Empty(t, urls)
}

// A last line without a newline is kept when the body ends before the cap.
func TestRobotsTxtUnterminatedLastLineKept(t *testing.T) {
	urls := visitRobots(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "Disallow: /first\nDisallow: /last")
	})
	require.Len(t, urls, 2)
	require.True(t, strings.HasSuffix(urls[1], "/last"), urls)
}

// A body that is exactly the cap long is complete: nothing is dropped.
func TestRobotsTxtBodyExactlyAtCapKeepsLastLine(t *testing.T) {
	tail := "Disallow: /edge"
	urls := visitRobots(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, robotsPadding(maxRobotsSize-len(tail))+tail)
	})
	require.Len(t, urls, 1)
	require.True(t, strings.HasSuffix(urls[0], "/edge"), urls)
}

// A -max-response-size below the RFC 9309 minimum tightens the robots.txt cap.
func TestRobotsTxtHonoursSmallerMaxResponseSize(t *testing.T) {
	urls := visitRobotsWithBodyLimit(t, func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 2000; i++ {
			if _, err := fmt.Fprintf(w, "Disallow: /p%04d\n", i); err != nil {
				return
			}
		}
	}, 1024)
	require.NotEmpty(t, urls)
	require.LessOrEqual(t, len(urls), (1024/len("Disallow: /p0000\n"))+1)
	require.Less(t, len(urls), 2000)
}

// A -max-response-size above the minimum cannot widen the cap.
func TestRobotsTxtMaxResponseSizeCannotWidenCap(t *testing.T) {
	urls := visitRobotsWithBodyLimit(t, func(w http.ResponseWriter, r *http.Request) {
		line := "Disallow: /a\n"
		for written := 0; written < 8<<20; written += len(line) {
			if _, err := fmt.Fprint(w, line); err != nil {
				return
			}
		}
	}, 8<<20)
	require.NotEmpty(t, urls)
	require.LessOrEqual(t, len(urls), (maxRobotsSize/len("Disallow: /a\n"))+1)
}

// A line the parser cannot fit ends the scan; the failure is reported instead
// of returning the rules of a file that was only partly read.
func TestParseReaderReportsScannerError(t *testing.T) {
	parsed, err := urlutil.Parse("http://example.com/robots.txt")
	require.NoError(t, err)
	crawler := &robotsTxtCrawler{}
	long := "Disallow: /ok\n" + strings.Repeat("x", 4096)
	_, err = crawler.parseReader(strings.NewReader(long), &http.Response{Request: &http.Request{URL: parsed.URL}}, 1024)
	require.Error(t, err)
	require.Contains(t, err.Error(), "could not parse robots.txt")
}

// A connection that drops mid-body leaves a half-written last line, and half a
// directive is not one: "Disallow: /admin/pri" must not report /admin/pri.
func TestRobotsTxtDirectiveCutByAReadErrorIsDropped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// a chunked body keeps the chunks that arrived when the connection
		// drops, which is how a half-written last line reaches the parser
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "User-agent: *\nDisallow: /\nAllow: /first\nAllow: /admin/pri")
		w.(http.Flusher).Flush()
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}))
	defer srv.Close()

	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSingle)
	known := New(client, "robotstxt")
	requests, err := known.RequestWithContext(context.Background(), srv.URL)
	require.NoError(t, err)
	var urls []string
	for _, r := range requests {
		urls = append(urls, r.URL)
	}
	for _, u := range urls {
		require.False(t, strings.HasSuffix(u, "/admin/pri"), "a line the connection never finished became a rule: %v", urls)
	}
	require.True(t, strings.HasSuffix(urls[len(urls)-1], "/first"), urls)
}
