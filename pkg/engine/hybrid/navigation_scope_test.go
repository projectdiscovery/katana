package hybrid

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// TestNavigationStaysInScope serves a page whose script sends the browser to
// another port of the seed host, which the in-scope pattern excludes. The
// browser must not request it.
func TestNavigationStaysInScope(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var other seen
	otherSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.record(r, "X-Api-Key")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>other</body></html>"))
	}))
	defer otherSite.Close()

	var main seen
	mainSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		main.record(r, "X-Api-Key")
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><body><script>location.href = "%s/scripted";</script></body></html>`, otherSite.URL)
	}))
	defer mainSite.Close()

	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:          1,
		FieldScope:        "fqdn",
		BodyReadSize:      math.MaxInt,
		Timeout:           10,
		TimeStable:        1,
		Concurrency:       1,
		Parallelism:       1,
		RateLimit:         150,
		Strategy:          "depth-first",
		Headless:          true,
		HeadlessNoSandbox: true,
		Scope:             []string{regexp.QuoteMeta(mainSite.URL)},
		OnResult:          func(output.Result) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	_ = crawler.Crawl(mainSite.URL)

	_, ok := main.get("/")
	require.True(t, ok, "the seed was not requested")
	_, ok = other.get("/scripted")
	require.False(t, ok, "the browser navigated to a URL outside the crawl scope")
}
