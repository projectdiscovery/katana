package headless

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// -host-header values go only to their exact host, even one outside the
// crawl scope, and a host cookie is joined to the cookies the site set.
func TestHostHeadersGoToTheirHostOnly(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var mu sync.Mutex
	got := map[string]http.Header{}
	record := func(r *http.Request) {
		mu.Lock()
		got[r.URL.Path] = r.Header.Clone()
		mu.Unlock()
	}
	third := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = fmt.Fprint(w, "var x = 1;")
	}))
	defer third.Close()
	thirdPort := third.Listener.Addr().(*net.TCPAddr).Port

	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r)
		if r.URL.Path == "/hop.js" {
			http.Redirect(w, r, fmt.Sprintf("http://localhost:%d/landed.js", thirdPort), http.StatusFound)
			return
		}
		if r.URL.Path == "/local.js" {
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = fmt.Fprint(w, "var y = 1;")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "site", Value: "x", Path: "/"})
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><body><script src="/local.js"></script><script src="/hop.js"></script><script src="http://localhost:%d/third.js"></script></body></html>`, thirdPort)
	}))
	defer site.Close()

	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:          1,
		FieldScope:        "fqdn",
		BodyReadSize:      math.MaxInt,
		Timeout:           int(pageMaxTimeout(nil) / time.Second),
		Concurrency:       1,
		Parallelism:       1,
		RateLimit:         150,
		Strategy:          "depth-first",
		Headless:          true,
		HeadlessNoSandbox: true,
		Silent:            true,
		HostHeaders:       []string{"localhost=X-Tenant: b", "127.0.0.1=Cookie: tenant=a", "127.0.0.1=X-Site: a"},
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
	require.Contains(t, got, "/third.js", "the other host's script was not requested")
	require.Equal(t, "b", got["/third.js"].Get("X-Tenant"))
	require.Empty(t, got["/third.js"].Get("Cookie"))
	require.Empty(t, got["/"].Get("X-Tenant"), "a host header must not reach another host")
	require.Contains(t, got, "/local.js", "the site's own script was not requested")
	require.Contains(t, got["/local.js"].Get("Cookie"), "site=x", "the site's own cookie must be kept")
	require.Contains(t, got["/local.js"].Get("Cookie"), "tenant=a")
	require.Equal(t, "a", got["/hop.js"].Get("X-Site"))
	require.Contains(t, got, "/landed.js", "the redirect to the other host was not followed")
	require.Empty(t, got["/landed.js"].Get("X-Site"), "a host header must not follow a redirect to another host")
	require.Equal(t, "b", got["/landed.js"].Get("X-Tenant"), "the redirect target gets its own host headers")
}
