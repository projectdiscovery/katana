package headless

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// TestCustomHeadersFollowHostScopeNotURLPatterns crawls a page whose script
// matches an out-of-scope URL pattern. The host is in scope, so the script
// request still carries the -H values; a URL pattern decides what is crawled,
// not who receives the credentials.
func TestCustomHeadersFollowHostScopeNotURLPatterns(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var mu sync.Mutex
	seen := map[string]string{}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path] = r.Header.Get("X-Api-Key")
		mu.Unlock()
		if r.URL.Path == "/static/app.js" {
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = fmt.Fprint(w, "var x = 1;")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><body><script src="/static/app.js"></script></body></html>`)
	}))
	defer site.Close()

	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:          1,
		FieldScope:        "fqdn",
		BodyReadSize:      math.MaxInt,
		Timeout:           10,
		Concurrency:       1,
		Parallelism:       1,
		RateLimit:         150,
		Strategy:          "depth-first",
		Headless:          true,
		HeadlessNoSandbox: true,
		Silent:            true,
		CustomHeaders:     []string{"X-Api-Key: secret"},
		OutOfScope:        []string{`/static/`},
		OnResult:          func(output.Result) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	require.NoError(t, crawler.Crawl(site.URL))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, "secret", seen["/"], "the page request carries the header")
	v, ok := seen["/static/app.js"]
	require.True(t, ok, "the script was not requested")
	require.Equal(t, "secret", v, "in-scope host: a URL pattern must not remove the header")
}

// TestHostHeaderOverrideDoesNotStallNavigation checks that a -H "Host: ..."
// value, which Chrome may refuse as a request override, does not leave the
// intercepted request paused until the navigation times out.
func TestHostHeaderOverrideDoesNotStallNavigation(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	var mu sync.Mutex
	var tokens []string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tokens = append(tokens, r.Header.Get("X-Api-Key"))
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><body>ok</body></html>`)
	}))
	defer site.Close()

	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth: 1, FieldScope: "fqdn", BodyReadSize: math.MaxInt, Timeout: 8,
		Concurrency: 1, Parallelism: 1, RateLimit: 150, Strategy: "depth-first",
		Headless: true, HeadlessNoSandbox: true, Silent: true,
		CustomHeaders: []string{"Host: vhost.example", "X-Api-Key: secret"},
		OnResult:      func(output.Result) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	// A paused request never reaches the server, so the server seeing the
	// header is the signal that the navigation did not stall. The wall time is
	// not asserted: it includes the browser start and varies by runner.
	_ = crawler.Crawl(site.URL)
	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, tokens, "secret", "the request stalled or the other custom headers were not sent")
}
