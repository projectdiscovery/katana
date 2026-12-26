package headless

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/internal/testutils/browserlimit"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// TestNavigationStaysInScope serves a page whose script sends the browser to
// another port of the seed host, which the in-scope pattern excludes. The
// browser must not request it.
func TestNavigationStaysInScope(t *testing.T) {
	t.Parallel()
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	browserlimit.Acquire(t)

	var mu sync.Mutex
	seen := map[string]bool{}
	record := func(r *http.Request) {
		mu.Lock()
		seen[r.Host+r.URL.Path] = true
		mu.Unlock()
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html><body>other</body></html>")
	}))
	defer other.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><body><script>setTimeout(function(){ location.href = "%s/scripted"; }, 200);</script></body></html>`, other.URL)
	}))
	defer site.Close()

	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:           1,
		FieldScope:         "fqdn",
		BodyReadSize:       math.MaxInt,
		Timeout:            10,
		Concurrency:        1,
		Parallelism:        1,
		RateLimit:          150,
		Strategy:           "depth-first",
		Headless:           true,
		HeadlessNoSandbox:  true,
		UseInstalledChrome: true,
		Silent:             true,
		Scope:              []string{regexp.QuoteMeta(site.URL)},
		OnResult:           func(output.Result) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	_ = crawler.Crawl(site.URL)

	mu.Lock()
	defer mu.Unlock()
	require.True(t, seen[site.Listener.Addr().String()+"/"], "the seed was not requested")
	require.False(t, seen[other.Listener.Addr().String()+"/scripted"], "the browser navigated to a URL outside the crawl scope")
}
