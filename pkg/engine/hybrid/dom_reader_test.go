package hybrid

import (
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// navigateRequest rebuilds the DOM twice: escaped markup for the goquery
// reader the link parsers read, and raw markup for the Body the regex endpoint
// parser scans. A quote inside an attribute value must not inject an element
// into the reader, and the Body must keep the decoded value.
func TestNavigateRequestEscapesAttributesForReader(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var mu sync.Mutex
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits = append(hits, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/" {
			_, _ = w.Write([]byte(`<html><body>leaf</body></html>`))
			return
		}
		// The title is a single attribute value. Unescaped, it closes the
		// attribute and the tag and opens a link the page never contained.
		// The second anchor keeps an endpoint with an entity in a data attribute,
		// which only the regex parser reads from the Body.
		_, _ = w.Write([]byte(`<html><body>` +
			`<a href="/real-link" title='x"><a href="/injected-link">y'>real</a>` +
			`<a data-x="./decoded-page?a=1&amp;b=2">decoded</a>` +
			`</body></html>`))
	}))
	defer srv.Close()

	var results []output.Result
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:          2,
		FieldScope:        "rdn",
		BodyReadSize:      math.MaxInt,
		Timeout:           8,
		TimeStable:        1,
		Concurrency:       1,
		Parallelism:       1,
		RateLimit:         150,
		Strategy:          "depth-first",
		PageLoadStrategy:  "heuristic",
		ScrapeJSResponses: true,
		Headless:          true,
		HeadlessNoSandbox: true,
		OnResult: func(r output.Result) {
			mu.Lock()
			defer mu.Unlock()
			results = append(results, r)
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, results)

	var urls []string
	for _, r := range results {
		if r.Request != nil {
			urls = append(urls, r.Request.URL)
		}
	}
	contains := func(list []string, sub string) bool {
		for _, s := range list {
			if strings.Contains(s, sub) {
				return true
			}
		}
		return false
	}

	require.True(t, contains(urls, "/real-link"), "the real link must still be discovered: %v", urls)
	require.False(t, contains(urls, "/injected-link"), "an attribute value must not inject a link into the reader: %v", urls)
	require.False(t, contains(hits, "/injected-link"), "the injected link must never be requested: %v", hits)
	require.True(t, contains(urls, "/decoded-page?a=1&b=2"), "the regex parser must see the decoded attribute value in Body: %v", urls)
}
