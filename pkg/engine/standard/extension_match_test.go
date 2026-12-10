package standard

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// -em limits the output, not the crawl. With -em js the seed and the html pages
// are not output, but they must still be requested for the scripts they link.
func TestCrawlExtensionMatchKeepsCrawlingPages(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/docs/index.html">docs</a><script src="/top.js"></script><img src="/logo.png"></body></html>`)
		case "/docs/index.html":
			_, _ = fmt.Fprint(w, `<html><body><script src="/docs/deep.js"></script></body></html>`)
		case "/top.js", "/docs/deep.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = fmt.Fprintf(w, `var script = %q;`, r.URL.Path)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	crawl := func(match []string) []string {
		var mu sync.Mutex
		var got []string
		options, err := types.NewCrawlerOptions(&types.Options{
			MaxDepth:        3,
			FieldScope:      "rdn",
			BodyReadSize:    math.MaxInt,
			Timeout:         5,
			Concurrency:     1,
			Parallelism:     1,
			Strategy:        "breadth-first",
			Silent:          true,
			ExtensionsMatch: match,
			OnResult: func(r output.Result) {
				mu.Lock()
				defer mu.Unlock()
				got = append(got, r.Request.URL)
			},
		})
		require.NoError(t, err)
		t.Cleanup(func() { _ = options.Close() })
		crawler, err := New(options)
		require.NoError(t, err)
		require.NoError(t, crawler.Crawl(srv.URL+"/"))
		mu.Lock()
		defer mu.Unlock()
		sort.Strings(got)
		return got
	}

	require.Equal(t, []string{srv.URL + "/docs/deep.js", srv.URL + "/top.js"}, crawl([]string{"js"}),
		"-em js outputs the scripts, including the one only an html page links")
	require.Equal(t, []string{srv.URL + "/logo.png"}, crawl([]string{"png"}),
		"-em png requests and outputs a png although the default filter lists it")
}
