package hybrid

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// TestHostHeaderOverrideDoesNotStallNavigation checks that a -H "Host: ..."
// value, which Chrome may refuse as a request override, does not leave the
// intercepted request paused until the navigation times out.
func TestHostHeaderOverrideDoesNotStallNavigation(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	var mu sync.Mutex
	var hosts []string
	var tokens []string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, r.Host)
		tokens = append(tokens, r.Header.Get("X-Api-Key"))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer site.Close()

	var results []output.Result
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth: 1, FieldScope: "fqdn", BodyReadSize: math.MaxInt, Timeout: 8, TimeStable: 1,
		Concurrency: 1, Parallelism: 1, RateLimit: 150, Strategy: "depth-first",
		Headless: true, HeadlessNoSandbox: true,
		CustomHeaders: []string{"Host: vhost.example", "X-Api-Key: secret"},
		OnResult: func(r output.Result) {
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	require.NoError(t, crawler.Crawl(site.URL))

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, hosts, "the page was never requested")
	for _, r := range results {
		require.Empty(t, r.Error, "navigation error: %s", r.Error)
	}
	require.Contains(t, tokens, "secret", "the other custom headers are still sent")
}

func TestScopedHeadersWithBlockedResources(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	var imageRequests atomic.Int32
	var mu sync.Mutex
	var docTokens []string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/logo.png" {
			imageRequests.Add(1)
			w.Header().Set("Content-Type", "image/png")
			return
		}
		mu.Lock()
		docTokens = append(docTokens, r.Header.Get("X-Api-Key"))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><body><img src="/logo.png"></body></html>`)
	}))
	defer site.Close()

	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth: 1, FieldScope: "fqdn", BodyReadSize: math.MaxInt, Timeout: 8, TimeStable: 1,
		Concurrency: 1, Parallelism: 1, RateLimit: 150, Strategy: "depth-first",
		Headless: true, HeadlessNoSandbox: true,
		CustomHeaders:  []string{"X-Api-Key: secret"},
		BlockResources: []string{"image"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	require.NoError(t, crawler.Crawl(site.URL))

	require.Zero(t, imageRequests.Load(), "blocked image resource must not be fetched when custom headers are set")
	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, docTokens, "secret", "in-scope document must still receive custom headers")
}
