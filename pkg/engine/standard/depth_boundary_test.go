package standard

import (
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// A page fetched at the depth boundary is reported once. A page that carries
// an extracted field - an address in the body, say - emits a carrier request
// for those fields at the child depth, and at the boundary that carrier is
// beyond the depth: it was reported as "max depth reached" for a URL that had
// just been fetched, a line with no tag and no source.
func TestDepthBoundaryPageIsNotAlsoReportedAsBeyondDepth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<html><body>root mail a@one.example <a href="/a">a</a></body></html>`))
		case "/a":
			_, _ = w.Write([]byte(`<html><body>mid mail b@two.example <a href="/b">b</a></body></html>`))
		default:
			_, _ = w.Write([]byte(`<html><body>deep mail c@three.example</body></html>`))
		}
	}))
	defer srv.Close()

	var mu sync.Mutex
	fetched := map[string]int{}
	beyond := map[string]int{}
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:     1,
		FieldScope:   "rdn",
		BodyReadSize: math.MaxInt,
		Timeout:      5,
		Retries:      1,
		Concurrency:  1,
		Parallelism:  1,
		RateLimit:    150,
		Silent:       true,
		Strategy:     "breadth-first",
		OnResult: func(r output.Result) {
			mu.Lock()
			defer mu.Unlock()
			if r.Error == common.ErrMaxDepthReached.Error() {
				beyond[r.Request.URL]++
				return
			}
			if r.Response != nil {
				fetched[r.Request.URL]++
			}
		},
	})
	require.NoError(t, err)
	defer func() { _ = options.Close() }()
	crawler, err := New(options)
	require.NoError(t, err)
	defer func() { _ = crawler.Close() }()

	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, fetched, "no page was fetched")
	for url := range fetched {
		require.Zero(t, beyond[url], "%s was reported as fetched and as beyond the depth", url)
	}
}
