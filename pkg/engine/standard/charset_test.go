package standard

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// gbkPage is a page that declares GBK and writes its two references as GBK
// bytes: 中文 in the path of one, café in the other.
const gbkPage = `<html><body><a href="/` + "\xd6\xd0\xce\xc4" + `">path</a>` +
	`<a href="/caf` + "\xa8\xa6" + `">accent</a></body></html>`

func newCharsetCrawler(t *testing.T, onResult func(output.Result)) *Crawler {
	t.Helper()
	return newCharsetCrawlerWithBodyReadSize(t, math.MaxInt, onResult)
}

// newCharsetCrawlerWithBodyReadSize is newCharsetCrawler with the body cut at a
// byte count, the way -mrs cuts it.
func newCharsetCrawlerWithBodyReadSize(t *testing.T, bodyReadSize int, onResult func(output.Result)) *Crawler {
	t.Helper()
	if onResult == nil {
		onResult = func(output.Result) {}
	}
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:            2,
		FieldScope:          "rdn",
		BodyReadSize:        bodyReadSize,
		Timeout:             5,
		Retries:             0,
		Concurrency:         1,
		Parallelism:         1,
		Strategy:            "breadth-first",
		Silent:              true,
		DisableUniqueFilter: true,
		OnResult:            onResult,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	return crawler
}

// A reference is written in the charset of the page it is on. Reading a GBK
// page as UTF-8 asked the server for the bytes of the GBK text, which is a
// different URL than the one a browser requests.
func TestCrawlRequestsReferencesDecodedWithThePageCharset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=gbk")
			_, _ = w.Write([]byte(gbkPage))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html></html>")
	}))
	t.Cleanup(srv.Close)

	var (
		mu   sync.Mutex
		urls []string
	)
	crawler := newCharsetCrawler(t, func(r output.Result) {
		mu.Lock()
		defer mu.Unlock()
		urls = append(urls, r.Request.URL)
	})
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, urls, srv.URL+"/%E4%B8%AD%E6%96%87",
		"the path a browser reads from the GBK page")
	require.Contains(t, urls, srv.URL+"/caf%C3%A9",
		"the accented path a browser reads from the GBK page")
	for _, u := range urls {
		require.NotContains(t, u, "%D6%D0", "the GBK bytes of the path are not a URL")
		require.NotContains(t, u, "%A8%A6", "the GBK bytes of the accent are not a URL")
	}
}

// -mrs cuts the body at a byte count, which can land inside a character. The
// page is still UTF-8, so the references it carries are the ones a browser asks
// for; the label of a misconfigured server does not get to re-decode them
// because the last character was cut in half.
func TestCrawlKeepsReferencesOfABodyCutInsideACharacter(t *testing.T) {
	head := `<html><body><a href="/café">x</a><p>`
	page := head + strings.Repeat("é", 40) + "</p></body></html>"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
			_, _ = w.Write([]byte(page))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html></html>")
	}))
	t.Cleanup(srv.Close)

	var (
		mu   sync.Mutex
		urls []string
	)
	// five bytes into the run of two-byte characters, so the cut falls inside one
	crawler := newCharsetCrawlerWithBodyReadSize(t, len(head)+5, func(r output.Result) {
		mu.Lock()
		defer mu.Unlock()
		urls = append(urls, r.Request.URL)
	})
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, urls, srv.URL+"/caf%C3%A9", "the path a browser reads from the utf-8 page")
	for _, u := range urls {
		require.NotContains(t, u, "%C3%83%C2%A9", "the accent is not re-read as two latin-1 characters")
	}
}

// The text the parsers read is decoded, and the bytes the server sent are what
// a stored response keeps.
func TestMakeRequestDecodesTheBodyAndKeepsTheSentBytes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=gbk")
		_, _ = w.Write([]byte(gbkPage))
	}))
	t.Cleanup(srv.Close)

	crawler := newCharsetCrawler(t, nil)
	session, err := crawler.NewCrawlSessionWithURL(srv.URL)
	require.NoError(t, err)
	t.Cleanup(session.CancelFunc)

	resp, err := crawler.makeRequest(session, &navigation.Request{Method: http.MethodGet, URL: srv.URL})
	require.NoError(t, err)

	require.Contains(t, resp.Body, "中文", "the body is read as the charset the page declares")
	require.Contains(t, resp.Body, "café")
	require.NotContains(t, resp.Body, "\xd6\xd0\xce\xc4", "the body is not left as raw GBK bytes")
	require.Contains(t, resp.Raw, "\xd6\xd0\xce\xc4", "the stored response keeps the bytes the server sent")

	href, ok := resp.Reader.Find("a").First().Attr("href")
	require.True(t, ok)
	require.Equal(t, srv.URL+"/%E4%B8%AD%E6%96%87", resp.DocumentURL(href))
}

// A charset declared only by a meta tag is the one a browser uses when the
// header names none.
func TestMakeRequestUsesTheMetaCharset(t *testing.T) {
	page := "<html><head><meta charset=\"windows-1251\"></head>" +
		"<body><a href=\"/\xef\xf0\xe8\xe2\xe5\xf2\">cyrillic</a></body></html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(page))
	}))
	t.Cleanup(srv.Close)

	crawler := newCharsetCrawler(t, nil)
	session, err := crawler.NewCrawlSessionWithURL(srv.URL)
	require.NoError(t, err)
	t.Cleanup(session.CancelFunc)

	resp, err := crawler.makeRequest(session, &navigation.Request{Method: http.MethodGet, URL: srv.URL})
	require.NoError(t, err)

	href, ok := resp.Reader.Find("a").First().Attr("href")
	require.True(t, ok)
	require.Equal(t, srv.URL+"/%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82", resp.DocumentURL(href))
}

// A binary body has no text to decode, and rewriting it would hide the format
// the content-type sniff reads from its magic bytes.
func TestMakeRequestLeavesABinaryBodyAlone(t *testing.T) {
	png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte(png))
	}))
	t.Cleanup(srv.Close)

	crawler := newCharsetCrawler(t, nil)
	session, err := crawler.NewCrawlSessionWithURL(srv.URL)
	require.NoError(t, err)
	t.Cleanup(session.CancelFunc)

	resp, err := crawler.makeRequest(session, &navigation.Request{Method: http.MethodGet, URL: srv.URL})
	require.NoError(t, err)
	require.Equal(t, png, resp.Body)
}

// gbkQueryPage declares GBK and writes a reference whose query is GBK bytes.
// A browser sends that query as GBK: the path of a URL is UTF-8 on the wire,
// but its query is the charset of the page.
const gbkQueryPage = `<html><body><a href="/s?q=` + "\xd6\xd0\xce\xc4" + `">search</a></body></html>`

func TestCrawlRequestsLinkQueryInThePageCharset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=gbk")
			_, _ = w.Write([]byte(gbkQueryPage))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html></html>")
	}))
	t.Cleanup(srv.Close)

	var (
		mu   sync.Mutex
		urls []string
	)
	crawler := newCharsetCrawler(t, func(r output.Result) {
		mu.Lock()
		defer mu.Unlock()
		urls = append(urls, r.Request.URL)
	})
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, urls, srv.URL+"/s?q=%D6%D0%CE%C4",
		"the query a browser sends from the GBK page")
	for _, u := range urls {
		require.NotContains(t, u, "/s?q=%E4%B8%AD%E6%96%87",
			"the UTF-8 bytes of the query are not what a GBK page sends")
	}
}

// gbkFormPage declares GBK and carries a form whose value is GBK bytes. A
// browser submits that value in the charset of the page, so a backend that
// answers in GBK reads it.
const gbkFormPage = `<html><body><form action="/search" method="get">` +
	`<input name="q" value="` + "\xd6\xd0\xce\xc4" + `">` +
	`<input type="submit" value="go"></form></body></html>`

func newFormFillCrawler(t *testing.T, onResult func(output.Result)) *Crawler {
	t.Helper()
	if onResult == nil {
		onResult = func(output.Result) {}
	}
	options, err := types.NewCrawlerOptions(&types.Options{
		// a link to a page that carries a form, and the submission itself
		MaxDepth:            3,
		FieldScope:          "rdn",
		BodyReadSize:        math.MaxInt,
		Timeout:             5,
		Retries:             0,
		Concurrency:         1,
		Parallelism:         1,
		Strategy:            "breadth-first",
		Silent:              true,
		DisableUniqueFilter: true,
		AutomaticFormFill:   true,
		OnResult:            onResult,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	return crawler
}

// A form is submitted in the charset of the page it is on: the value of a
// field written as GBK bytes goes out as GBK bytes, not as UTF-8.
func TestCrawlSubmitsFormValuesInThePageCharset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=gbk")
			_, _ = w.Write([]byte(gbkFormPage))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html></html>")
	}))
	t.Cleanup(srv.Close)

	var (
		mu   sync.Mutex
		urls []string
	)
	crawler := newFormFillCrawler(t, func(r output.Result) {
		mu.Lock()
		defer mu.Unlock()
		urls = append(urls, r.Request.URL)
	})
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	// The hex case of an escape carries no meaning, so compare lowercased.
	var submitted []string
	for _, u := range urls {
		submitted = append(submitted, strings.ToLower(u))
	}
	require.Contains(t, submitted, strings.ToLower(srv.URL+"/search?q=%D6%D0%CE%C4"),
		"the form value a browser submits from the GBK page")
	for _, u := range submitted {
		require.NotContains(t, u, "%e4%b8%ad%e6%96%87", "a UTF-8 form value is not what a GBK page submits")
	}
}

// A form POST is written in the charset of the page that carries it, on both
// paths that submit one: the form's own action, and a button's formaction.
func TestCrawlSubmitsFormPostBodiesInThePageCharset(t *testing.T) {
	const gbkValue = "\xd6\xd0\xce\xc4" // 中文 as GBK bytes
	pages := map[string]string{
		"/": `<html><body><a href="/plain">plain</a><a href="/faction">faction</a></body></html>`,
		"/plain": `<html><body><form action="/post1" method="post">` +
			`<input name="q" value="` + gbkValue + `">` +
			`<input type="submit" value="go"></form></body></html>`,
		"/faction": `<html><body><form action="/post1" method="post">` +
			`<input name="q" value="` + gbkValue + `">` +
			`<button formaction="/post2">go</button></form></body></html>`,
	}

	var (
		mu     sync.Mutex
		bodies = map[string][]string{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if page, ok := pages[r.URL.Path]; ok {
			w.Header().Set("Content-Type", "text/html; charset=gbk")
			_, _ = fmt.Fprint(w, page)
			return
		}
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			bodies[r.URL.Path] = append(bodies[r.URL.Path], string(body))
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html></html>")
	}))
	t.Cleanup(srv.Close)

	crawler := newFormFillCrawler(t, nil)
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{"/post1", "/post2"} {
		require.NotEmpty(t, bodies[path], "the %s submission a browser makes from the GBK page", path)
		for _, body := range bodies[path] {
			require.Contains(t, strings.ToLower(body), "q=%d6%d0%ce%c4",
				"the %s body carries the form value as the bytes of the page charset", path)
			require.NotContains(t, strings.ToLower(body), "%e4%b8%ad%e6%96%87",
				"a UTF-8 form body is not what a GBK page submits")
		}
	}
}

// windows1252Page writes the same character twice: once in a reference the
// document makes and once in a URL a script builds. A browser writes the first
// in the charset of the page and the second as UTF-8.
const windows1252Page = `<html><body><a href="/doc?q=` + "\xe9" + `">doc</a>` +
	`<script>fetch("/api/search.php?q=` + "\xe9" + `")</script></body></html>`

func newScriptCharsetCrawler(t *testing.T, onResult func(output.Result)) *Crawler {
	t.Helper()
	if onResult == nil {
		onResult = func(output.Result) {}
	}
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:            2,
		FieldScope:          "rdn",
		BodyReadSize:        math.MaxInt,
		Timeout:             5,
		Retries:             0,
		Concurrency:         1,
		Parallelism:         1,
		Strategy:            "breadth-first",
		Silent:              true,
		DisableUniqueFilter: true,
		ScrapeJSResponses:   true,
		OnResult:            onResult,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	return crawler
}

// A reference the document makes goes out in the charset of the page, and a URL
// a script builds goes out as UTF-8. Both directions are asserted on the same
// page, so a regression on either side fails this one test.
func TestCrawlResolvesScriptURLsAsUTF8AndDocumentReferencesInThePageCharset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=windows-1252")
			_, _ = w.Write([]byte(windows1252Page))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html></html>")
	}))
	t.Cleanup(srv.Close)

	var (
		mu   sync.Mutex
		urls []string
	)
	crawler := newScriptCharsetCrawler(t, func(r output.Result) {
		mu.Lock()
		defer mu.Unlock()
		urls = append(urls, strings.ToLower(r.Request.URL))
	})
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	// The hex case of an escape carries no meaning, so compare lowercased.
	require.Contains(t, urls, strings.ToLower(srv.URL+"/doc?q=%E9"),
		"the document reference goes out as the bytes of the page charset")
	require.Contains(t, urls, strings.ToLower(srv.URL+"/api/search.php?q=%C3%A9"),
		"the URL a script built goes out as UTF-8")
	for _, u := range urls {
		require.NotContains(t, u, "/doc?q=%c3%a9",
			"a document reference is not written as UTF-8 on a windows-1252 page")
		require.NotContains(t, u, "/api/search.php?q=%e9",
			"a URL a script built is not written in the page charset")
	}
}

// Two pages, one per defect in the meta fallback: a page whose header names
// UTF-8 and whose meta tag claims GBK, and a page whose only "declaration" is
// the text charset=gbk inside a script body.
func TestCrawlKeepsTheHeaderCharsetAndIgnoresAMetaLookalike(t *testing.T) {
	pages := map[string]string{
		"/":    `<html><body><a href="/hdr">hdr</a><a href="/scr">scr</a></body></html>`,
		"/hdr": `<html><head><meta charset="gbk"></head><body><a href="/hdr-out?q=&#20013;">x</a></body></html>`,
		"/scr": `<html><head><script>var a = "charset=gbk";</script></head><body><a href="/scr-out?q=&#20013;">x</a></body></html>`,
	}
	headers := map[string]string{"/hdr": "text/html; charset=utf-8"}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if page, ok := pages[r.URL.Path]; ok {
			contentType := headers[r.URL.Path]
			if contentType == "" {
				contentType = "text/html"
			}
			w.Header().Set("Content-Type", contentType)
			_, _ = fmt.Fprint(w, page)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html></html>")
	}))
	t.Cleanup(srv.Close)

	var (
		mu   sync.Mutex
		urls []string
	)
	crawler := newCharsetCrawler(t, func(r output.Result) {
		mu.Lock()
		defer mu.Unlock()
		urls = append(urls, strings.ToLower(r.Request.URL))
	})
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	// A page with no charset to convert to keeps the query as the UTF-8 text it
	// is, so the character itself stands where a GBK page would write %D6%D0.
	require.Contains(t, urls, srv.URL+"/hdr-out?q=\u4e2d",
		"the header named UTF-8, so a meta tag cannot put the query in GBK")
	require.Contains(t, urls, srv.URL+"/scr-out?q=\u4e2d",
		"a charset= in a script body is not a declaration")
	for _, u := range urls {
		require.NotContains(t, u, "%d6%d0", "neither page declared GBK")
	}
}

// gbkAcceptCharsetPage declares GBK and carries two forms over the same value:
// one that names UTF-8 as its submission encoding and one that names nothing.
const gbkAcceptCharsetPage = `<html><body>` +
	`<form action="/utf8" method="get" accept-charset="UTF-8">` +
	`<input name="q" value="` + "\xd6\xd0\xce\xc4" + `">` +
	`<input type="submit" value="go"></form>` +
	`<form action="/page" method="get">` +
	`<input name="q" value="` + "\xd6\xd0\xce\xc4" + `">` +
	`<input type="submit" value="go"></form>` +
	`</body></html>`

// A form's accept-charset overrides the charset of the page for its data set,
// while a form that names none keeps submitting in the page's charset.
func TestCrawlHonoursTheFormAcceptCharset(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=gbk")
			_, _ = fmt.Fprint(w, gbkAcceptCharsetPage)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html></html>")
	}))
	t.Cleanup(srv.Close)

	var (
		mu   sync.Mutex
		urls []string
	)
	crawler := newFormFillCrawler(t, func(r output.Result) {
		mu.Lock()
		defer mu.Unlock()
		urls = append(urls, strings.ToLower(r.Request.URL))
	})
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, urls, strings.ToLower(srv.URL+"/utf8?q=%E4%B8%AD%E6%96%87"),
		"a form that names UTF-8 submits UTF-8, whatever the page declares")
	require.Contains(t, urls, strings.ToLower(srv.URL+"/page?q=%D6%D0%CE%C4"),
		"a form that names no charset submits the charset of the page")
}

// A redirect hop is parsed like any page, so the references it carries are read
// in the charset it declares. The crawl asks for gzip itself, so the transport
// leaves the hop compressed and the callback is what decodes it: without that
// decode the hop is parsed as gzip bytes and its link is never read.
func TestCrawlReadsTheReferencesOfARedirectHopWithItsCharset(t *testing.T) {
	// large and repetitive, so gzip does not store the link verbatim
	hopPage := `<html><body>` + strings.Repeat("<p>filler for the hop body</p>", 200) +
		`<a href="/` + "\xd6\xd0\xce\xc4" + `">next</a></body></html>`
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/" {
			var compressed bytes.Buffer
			zw := gzip.NewWriter(&compressed)
			_, _ = zw.Write([]byte(hopPage))
			_ = zw.Close()
			w.Header().Set("Content-Type", "text/html; charset=gbk")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Location", "/after")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write(compressed.Bytes())
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html></html>")
	}))
	t.Cleanup(srv.Close)

	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:      2,
		FieldScope:    "rdn",
		BodyReadSize:  math.MaxInt,
		Timeout:       5,
		Concurrency:   1,
		Parallelism:   1,
		Strategy:      "breadth-first",
		Silent:        true,
		CustomHeaders: goflags.StringSlice{"Accept-Encoding: gzip"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	require.NoError(t, crawler.Crawl(srv.URL))

	// what the server received is the signal: the hop's link written in GBK is the
	// path 中文, and reading the bytes as UTF-8 would ask for the GBK bytes instead
	require.Contains(t, paths, "/中文", "the hop's link was not read in the hop's charset")
	for _, p := range paths {
		require.NotEqual(t, "/\xd6\xd0\xce\xc4", p, "the GBK bytes of the hop's link were requested as a URL")
	}
}

// A redirect's Location is a header, not page text: it is resolved against the
// bytes the server sent, which is what the HTTP client followed, so recording the
// body charset on the hop must not re-encode the query and leave the crawl with a
// second request for the same redirect.
func TestCrawlFollowsARedirectWhoseLocationCarriesNonASCIIText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=windows-1252")
			// the header carries é as UTF-8, which is what a Go server writes, while
			// the body declares windows-1252: the client follows the header bytes
			w.Header().Set("Location", "/after?q=\xc3\xa9")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("<html><body>moved</body></html>"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html></html>")
	}))
	t.Cleanup(srv.Close)

	var (
		mu     sync.Mutex
		paths  []string
		afters int
	)
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=windows-1252")
			w.Header().Set("Location", "/after?q=\xc3\xa9")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("<html><body>moved</body></html>"))
			return
		}
		mu.Lock()
		afters++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html></html>")
	})
	crawler := newCharsetCrawler(t, func(r output.Result) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, r.Request.URL)
	})
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	// the server is what knows how many requests it received: the followed
	// redirect is not reported as a result of its own, so counting results hides
	// a second request for it
	require.Equal(t, 1, afters, "the followed redirect was requested again: %v", paths)
	for _, u := range paths {
		require.NotContains(t, u, "q=%E9", "the queue asked for the redirect again in the body's charset")
	}
}
