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

// TestCustomHeadersKeepSeedOriginDespiteURLPatterns crawls a page whose script
// matches an out-of-scope URL pattern. The script is on the seed's origin, so
// its request still carries the -H values: a URL pattern decides what is
// crawled, not whether the target's own resources get the credentials.
func TestCustomHeadersKeepSeedOriginDespiteURLPatterns(t *testing.T) {
	t.Parallel()
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	browserlimit.Acquire(t)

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
		CustomHeaders:      []string{"X-Api-Key: secret"},
		OutOfScope:         []string{`/static/`},
		OnResult:           func(output.Result) {},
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
	require.Equal(t, "secret", v, "seed origin: a URL pattern must not remove the header")
}

// TestHostHeaderOverrideDoesNotStallNavigation checks that a -H "Host: ..."
// value, which Chrome may refuse as a request override, does not leave the
// intercepted request paused until the navigation times out.
func TestHostHeaderOverrideDoesNotStallNavigation(t *testing.T) {
	t.Parallel()
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	browserlimit.Acquire(t)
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
		Headless: true, HeadlessNoSandbox: true, UseInstalledChrome: true, Silent: true,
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

// TestCustomHeadersSkipOtherPortOutsideScope loads a script from another port
// of the seed host while the in-scope pattern admits only the seed's port. The
// host matches, but the URL is outside the crawl scope and not on the seed's
// origin, so the -H values must not be sent to it.
func TestCustomHeadersSkipOtherPortOutsideScope(t *testing.T) {
	t.Parallel()
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	browserlimit.Acquire(t)

	var mu sync.Mutex
	seen := map[string]string{}
	record := func(r *http.Request) {
		mu.Lock()
		seen[r.Host+r.URL.Path] = r.Header.Get("X-Api-Key")
		mu.Unlock()
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = fmt.Fprint(w, "var z = 1;")
	}))
	defer other.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><body><script src="%s/other.js"></script></body></html>`, other.URL)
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
		CustomHeaders:      []string{"X-Api-Key: secret"},
		Scope:              []string{regexp.QuoteMeta(site.URL)},
		OnResult:           func(output.Result) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	require.NoError(t, crawler.Crawl(site.URL))

	mu.Lock()
	defer mu.Unlock()
	siteHost := site.Listener.Addr().String()
	otherHost := other.Listener.Addr().String()
	require.Equal(t, "secret", seen[siteHost+"/"], "the seed request carries the header")
	v, ok := seen[otherHost+"/other.js"]
	require.True(t, ok, "the script on the other port was not requested")
	require.Empty(t, v, "custom header sent to a URL outside the crawl scope")
}
