package files

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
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

// newOutOfScopeServer returns a server that records whether it was requested.
func newOutOfScopeServer(t *testing.T, requested *atomic.Bool) *httptest.Server {
	t.Helper()
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested.Store(true)
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>http://%s/outside-page</loc></url>
</urlset>`, r.Host)
	}))
	t.Cleanup(outside.Close)
	return outside
}

// hostScope only allows URLs on the host of the given server.
func hostScope(t *testing.T, ts *httptest.Server, seenRoots *[]string) ScopeValidator {
	t.Helper()
	parsed, err := url.Parse(ts.URL)
	require.Nil(t, err)
	return func(u *url.URL, rootHostname string) bool {
		*seenRoots = append(*seenRoots, rootHostname)
		return u.Host == parsed.Host
	}
}

// Nested sitemaps outside the crawl scope must not be requested, but are
// still returned so that they can be displayed as out of scope.
func TestSitemapXmlCrawlerNestedSitemapOutOfScope(t *testing.T) {
	var requested atomic.Bool
	outside := newOutOfScopeServer(t, &requested)

	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sitemap.xml":
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap><loc>%s/sitemap-1.xml</loc></sitemap>
<sitemap><loc>%s/outside.xml</loc></sitemap>
</sitemapindex>`, ts.URL, outside.URL)
		case "/sitemap-1.xml":
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<url><loc>%s/page1</loc></url>
</urlset>`, ts.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	var roots []string
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	requests, err := New(client, "sitemapxml", hostScope(t, ts, &roots)).RequestWithContext(context.Background(), ts.URL)
	require.Nil(t, err)

	requestsURLs := []string{}
	for _, navReq := range requests {
		requestsURLs = append(requestsURLs, navReq.URL)
	}
	require.ElementsMatch(t, []string{ts.URL + "/page1", outside.URL + "/outside.xml"}, requestsURLs, "could not get correct elements")
	require.False(t, requested.Load(), "out of scope sitemap was requested")
	require.NotEmpty(t, roots)
	for _, root := range roots {
		require.Equal(t, "127.0.0.1", root)
	}
}

// Redirects of nested sitemaps must not be followed outside the crawl scope.
func TestSitemapXmlCrawlerNestedSitemapRedirectOutOfScope(t *testing.T) {
	var requested atomic.Bool
	outside := newOutOfScopeServer(t, &requested)

	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sitemap.xml":
			_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap><loc>%s/redirect.xml</loc></sitemap>
</sitemapindex>`, ts.URL)
		case "/redirect.xml":
			http.Redirect(w, r, outside.URL+"/outside.xml", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	var roots []string
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	requests, err := New(client, "sitemapxml", hostScope(t, ts, &roots)).RequestWithContext(context.Background(), ts.URL)
	require.Nil(t, err)
	require.Empty(t, requests)
	require.False(t, requested.Load(), "out of scope redirect was followed")
}

// A nested sitemap served as a gzip file (no Content-Encoding header) must be
// decoded before XML parsing, and every referenced fetch goes through the
// request limiter.
func TestSitemapXmlCrawlerGzipNestedSitemapAndLimiter(t *testing.T) {
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = fmt.Fprintf(w, "Sitemap: %s/index.xml # main sitemap\n", ts.URL)
		case "/index.xml":
			_, _ = fmt.Fprintf(w, `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
<sitemap><loc>%s/child.xml.gz</loc></sitemap>
</sitemapindex>`, ts.URL)
		case "/child.xml.gz":
			w.Header().Set("Content-Type", "application/gzip")
			gz := gzip.NewWriter(w)
			_, _ = fmt.Fprintf(gz, `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>%s/gz-page</loc></url></urlset>`, ts.URL)
			_ = gz.Close()
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	known := New(client, "robotstxt")
	var limited []string
	known.SetRequestLimiter(func(_ context.Context, u *url.URL) error {
		limited = append(limited, u.Path)
		return nil
	})
	requests, err := known.RequestWithContext(context.Background(), ts.URL)
	require.Nil(t, err)

	urls := []string{}
	for _, navReq := range requests {
		urls = append(urls, navReq.URL)
	}
	require.Contains(t, urls, ts.URL+"/gz-page")
	// every known-file request waits for the crawl's limits, the robots.txt
	// fetch that named the sitemap included
	require.Equal(t, []string{"/robots.txt", "/index.xml", "/child.xml.gz"}, limited)
}

// A visitor error must not drop the requests already found by earlier visitors.
func TestKnownFilesKeepsPartialResultsOnError(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = fmt.Fprint(w, "Disallow: /admin\n")
		case "/sitemap.xml":
			// drop the connection so the sitemap visitor fails
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.Options{RetryMax: 0})
	requests, err := New(client, "robotstxt,sitemapxml").RequestWithContext(context.Background(), ts.URL)
	require.Error(t, err)
	require.Len(t, requests, 1)
	require.Equal(t, ts.URL+"/admin", requests[0].URL)
}

func TestSitemapIndexReferencingItselfIsFetchedOnce(t *testing.T) {
	var hits atomic.Int64
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		var sb strings.Builder
		sb.WriteString(`<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`)
		for i := 0; i < 8; i++ {
			fmt.Fprintf(&sb, "<sitemap><loc>%s/sitemap.xml</loc></sitemap>", ts.URL)
		}
		sb.WriteString(`</sitemapindex>`)
		_, _ = w.Write([]byte(sb.String()))
	}))
	defer ts.Close()
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	_, _ = New(client, "sitemapxml").RequestWithContext(context.Background(), ts.URL)
	require.EqualValues(t, 1, hits.Load(), "a sitemap that is already fetched is not fetched again")
}

// A sitemap listed by two parents gives its URLs once, not once per parent.
func TestSitemapSharedChildIsFetchedOnce(t *testing.T) {
	var childHits atomic.Int64
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sitemap.xml":
			_, _ = fmt.Fprintf(w, `<sitemapindex><sitemap><loc>%[1]s/a.xml</loc></sitemap><sitemap><loc>%[1]s/b.xml</loc></sitemap></sitemapindex>`, ts.URL)
		case "/a.xml", "/b.xml":
			_, _ = fmt.Fprintf(w, `<sitemapindex><sitemap><loc>%s/child.xml</loc></sitemap></sitemapindex>`, ts.URL)
		case "/child.xml":
			childHits.Add(1)
			_, _ = fmt.Fprintf(w, `<urlset><url><loc>%s/page</loc></url></urlset>`, ts.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	requests, err := New(client, "sitemapxml").RequestWithContext(context.Background(), ts.URL)
	require.NoError(t, err)
	require.EqualValues(t, 1, childHits.Load())
	require.Len(t, requests, 1)
}

// countingReader serves a urlset of about 80MB that is never closed and counts
// the bytes read from it.
type countingReader struct {
	read    int64
	started bool
	chunk   []byte
	left    []byte
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.read >= 80<<20 {
		return 0, io.EOF
	}
	if len(c.left) == 0 {
		if !c.started {
			c.started = true
			c.left = []byte(`<urlset>`)
		} else {
			c.left = c.chunk
		}
	}
	n := copy(p, c.left)
	c.left = c.left[n:]
	c.read += int64(n)
	return n, nil
}

// A plain XML sitemap is read up to the same cap as a gzip one, not without
// limit.
func TestSitemapXmlParseReaderStopsAtTheSizeCap(t *testing.T) {
	src := &countingReader{chunk: []byte(`<url><loc>https://example.com/a/b/c</loc></url>`)}
	sitemap, err := parseReader(src)
	require.NoError(t, err, "a sitemap over the cap keeps what was read before the cut")
	require.NotEmpty(t, sitemap.URLs)
	require.LessOrEqual(t, src.read, int64(maxSitemapSize)+64<<10, "bytes read past the cap")
}

// A sitemap first reached too deep to follow its references, and later reached
// from a shallower one, still gives its descendants, and is fetched once.
func TestSitemapXmlDescendantsKeptWhenReachedShallowerLater(t *testing.T) {
	var hits sync.Map
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := hits.LoadOrStore(r.URL.Path, new(atomic.Int32))
		n.(*atomic.Int32).Add(1)
		index := func(children ...string) {
			var b strings.Builder
			b.WriteString("<sitemapindex>")
			for _, c := range children {
				fmt.Fprintf(&b, "<sitemap><loc>%s%s</loc></sitemap>", ts.URL, c)
			}
			b.WriteString("</sitemapindex>")
			_, _ = fmt.Fprint(w, b.String())
		}
		switch r.URL.Path {
		case "/sitemap.xml":
			index("/a.xml", "/c.xml")
		case "/a.xml":
			index("/b.xml")
		case "/b.xml":
			index("/c.xml")
		case "/c.xml":
			index("/d.xml")
		case "/d.xml":
			_, _ = fmt.Fprintf(w, `<urlset><url><loc>%s/page-d</loc></url></urlset>`, ts.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	requests, err := New(client, "sitemapxml").RequestWithContext(context.Background(), ts.URL)
	require.NoError(t, err)
	require.Len(t, requests, 1, "page-d is reachable at depth 2 through the seed's own reference to c")
	for _, path := range []string{"/c.xml", "/d.xml"} {
		n, _ := hits.Load(path)
		require.EqualValues(t, 1, n.(*atomic.Int32).Load(), path)
	}
}

// robots.txt and sitemap.xml are visited one after the other in one run and
// share the record of fetched sitemaps.
func TestKnownFilesFetchesASitemapOnceAcrossVisitors(t *testing.T) {
	var sitemapHits atomic.Int32
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/robots.txt":
			_, _ = fmt.Fprintf(w, "User-agent: *\nSitemap: %s/sitemap.xml\n", ts.URL)
		case "/sitemap.xml":
			sitemapHits.Add(1)
			_, _ = fmt.Fprintf(w, `<urlset><url><loc>%s/page</loc></url></urlset>`, ts.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	_, err := New(client, "").RequestWithContext(context.Background(), ts.URL)
	require.NoError(t, err)
	require.EqualValues(t, 1, sitemapHits.Load())
}

// A sitemap that ends in the middle of an entry keeps the entries before it.
func TestSitemapXmlParseReaderKeepsEntriesBeforeTheCut(t *testing.T) {
	sitemap, err := parseReader(strings.NewReader(`<urlset><url><loc>https://example.com/a</loc></url><url><loc>https://example.com/b</loc></url><url><loc>https://exa`))
	require.NoError(t, err)
	require.Equal(t, []parsedURL{{Loc: "https://example.com/a"}, {Loc: "https://example.com/b"}}, sitemap.URLs)

	_, err = parseReader(strings.NewReader(`<urlset><url><loc>https://exa`))
	require.Error(t, err, "nothing to keep is still an error")
}

// A raw "&" is not valid XML, but it must not end the sitemap: the entry that
// holds it and the ones after it are kept.
func TestSitemapXmlParseReaderKeepsEntriesAfterARawAmpersand(t *testing.T) {
	want := []parsedURL{
		{Loc: "https://example.com/berlin"},
		{Loc: "https://example.com/shop?city=paris&page=2"},
		{Loc: "https://example.com/rome"},
	}
	tests := []struct {
		name string
		loc  string
		more string
	}{
		{name: "escaped", loc: "https://example.com/shop?city=paris&amp;page=2"},
		{name: "raw in the loc", loc: "https://example.com/shop?city=paris&page=2"},
		{name: "raw in a title", loc: "https://example.com/shop?city=paris&amp;page=2", more: "<news:title>Q&A: Paris & Rome</news:title>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry := "<loc>" + tt.loc + "</loc>" + tt.more
			sitemap, err := parseReader(strings.NewReader("<urlset><url><loc>https://example.com/berlin</loc></url><url>" + entry + "</url><url><loc>https://example.com/rome</loc></url></urlset>"))
			require.NoError(t, err)
			require.Equal(t, want, sitemap.URLs)

			index, err := parseReader(strings.NewReader("<sitemapindex><sitemap>" + entry + "</sitemap><sitemap><loc>https://example.com/rome</loc></sitemap></sitemapindex>"))
			require.NoError(t, err)
			require.Equal(t, want[1:], index.Sitemap)
		})
	}
}

func TestSitemapReferencesDifferingOnlyByFragmentAreFetchedOnce(t *testing.T) {
	var childHits atomic.Int64
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sitemap.xml":
			_, _ = fmt.Fprintf(w, `<sitemapindex><sitemap><loc>%[1]s/child.xml#a</loc></sitemap><sitemap><loc>%[1]s/child.xml#b</loc></sitemap><sitemap><loc>%[1]s/child.xml</loc></sitemap></sitemapindex>`, ts.URL)
		case "/child.xml":
			childHits.Add(1)
			_, _ = fmt.Fprintf(w, `<urlset><url><loc>%s/page</loc></url></urlset>`, ts.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	_, err := New(client, "sitemapxml").RequestWithContext(context.Background(), ts.URL)
	require.NoError(t, err)
	require.EqualValues(t, 1, childHits.Load(), "the fragment is not sent, so these are one sitemap")
}

func TestSitemapReferencesDifferingByQueryAreFetchedSeparately(t *testing.T) {
	var childHits atomic.Int64
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sitemap.xml":
			_, _ = fmt.Fprintf(w, `<sitemapindex><sitemap><loc>%[1]s/child.xml?p=1</loc></sitemap><sitemap><loc>%[1]s/child.xml?p=2</loc></sitemap></sitemapindex>`, ts.URL)
		case "/child.xml":
			childHits.Add(1)
			_, _ = fmt.Fprintf(w, `<urlset><url><loc>%s/page%s</loc></url></urlset>`, ts.URL, r.URL.Query().Get("p"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	requests, err := New(client, "sitemapxml").RequestWithContext(context.Background(), ts.URL)
	require.NoError(t, err)
	require.EqualValues(t, 2, childHits.Load())
	require.Len(t, requests, 2)
}

func TestInvalidSitemapFragmentDoesNotBlockValidChild(t *testing.T) {
	var childHits atomic.Int64
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sitemap.xml":
			_, _ = fmt.Fprintf(w, `<sitemapindex><sitemap><loc>%[1]s/child.xml#%%zz</loc></sitemap><sitemap><loc>%[1]s/child.xml</loc></sitemap></sitemapindex>`, ts.URL)
		case "/child.xml":
			childHits.Add(1)
			_, _ = fmt.Fprintf(w, `<urlset><url><loc>%s/page</loc></url></urlset>`, ts.URL)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	requests, err := New(client, "sitemapxml").RequestWithContext(context.Background(), ts.URL)
	require.NoError(t, err)
	require.EqualValues(t, 1, childHits.Load())
	require.Len(t, requests, 1)
}

// A sitemap whose body stops mid-entry, because the read failed or the host cut
// the response, still carries the entries written before the break. Those are
// parsed, and the half-written last one is not read as a URL.
func TestSitemapXmlCrawlerKeepsEntriesBeforeABrokenRead(t *testing.T) {
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			t.Error("test server cannot hijack the connection")
			return
		}
		conn, buf, err := hijacker.Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer func() { _ = conn.Close() }()
		body := fmt.Sprintf(`<urlset><url><loc>%s/page1</loc></url><url><loc>%s/page2</loc></url><url><loc>%s/partial`, ts.URL, ts.URL, ts.URL)
		// the announced length is what the whole sitemap would have been, so the
		// client sees the body end before the length it was promised
		_, _ = fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: %d\r\n\r\n%s", len(body)+200, body)
		_ = buf.Flush()
	}))
	defer ts.Close()

	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	requests, err := New(client, "sitemapxml").RequestWithContext(context.Background(), ts.URL)
	require.Nil(t, err)
	urls := []string{}
	for _, navReq := range requests {
		urls = append(urls, navReq.URL)
	}
	require.ElementsMatch(t, []string{ts.URL + "/page1", ts.URL + "/page2"}, urls)
}
