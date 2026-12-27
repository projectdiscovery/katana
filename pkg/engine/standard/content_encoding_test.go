package standard

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// A crawl that sets Accept-Encoding itself is handed the bytes the server sent:
// Go's transport only undoes the gzip it asked for itself. A page read as gzip
// bytes parses into no links at all, so the crawl stops at the seed.
func TestCrawlReadsACompressedPage(t *testing.T) {
	// enough repeated filler that gzip really compresses: a small body is
	// stored verbatim inside the gzip container, and its links would be
	// readable even without decoding
	filler := strings.Repeat("filler text that gzip compresses ", 200)

	var servedCompressed, sawCustom bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawCustom = r.Header.Get("X-Katana-Test") == "1"
		// the path is part of the body, so two pages of this server are not
		// the same content and the content filter keeps both
		page := fmt.Sprintf(`<html><body>%s path=%s <a href="/next">next</a></body></html>`, filler, r.URL.Path)
		if r.Header.Get("Accept-Encoding") != "" {
			servedCompressed = true
			var buf bytes.Buffer
			writer := gzip.NewWriter(&buf)
			_, _ = writer.Write([]byte(page))
			_ = writer.Close()
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(buf.Bytes())
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, page)
	}))
	t.Cleanup(srv.Close)

	results := map[string]output.Result{}
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:      2,
		BodyReadSize:  math.MaxInt,
		Timeout:       5,
		Concurrency:   1,
		Parallelism:   1,
		RateLimit:     150,
		Strategy:      "breadth-first",
		Silent:        true,
		CustomHeaders: goflags.StringSlice{"Accept-Encoding: gzip", "X-Katana-Test: 1"},
		OnResult:      func(r output.Result) { results[r.Request.URL] = r },
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	require.NoError(t, crawler.Crawl(srv.URL+"/"))
	require.True(t, sawCustom, "the custom headers must reach the request")
	require.True(t, servedCompressed, "the test server must answer compressed, or the case is not exercised")

	seed, ok := results[srv.URL+"/"]
	require.True(t, ok, "no result for the seed")
	require.NotNil(t, seed.Response)
	_, rawBody, found := strings.Cut(seed.Response.Raw, "\r\n\r\n")
	require.True(t, found, "the raw response has no body")
	require.True(t, strings.HasPrefix(rawBody, "\x1f\x8b"), "the wire body must be gzip, not decoded by the client")
	require.Contains(t, seed.Response.Body, `<a href="/next">next</a>`, "the page must be read, not the gzip stream")

	require.Contains(t, results, srv.URL+"/next", "the link of a compressed page must be crawled")
}
