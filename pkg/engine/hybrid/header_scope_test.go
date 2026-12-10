package hybrid

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// seen records the value of one request header per URL path.
type seen struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *seen) record(r *http.Request, header string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]string{}
	}
	s.m[r.URL.Path] = r.Header.Get(header)
}

func (s *seen) get(path string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[path]
	return v, ok
}

// TestCustomHeadersStayInScope crawls a page that loads a script from another
// host. The -H values must reach the in-scope host and must not be sent to the
// third-party host, as the standard and headless engines already do.
func TestCustomHeadersStayInScope(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var thirdParty, inScope seen
	var rawMu sync.Mutex
	var rawMain string
	third := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		thirdParty.record(r, "X-Api-Key")
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte("var x = 1;"))
	}))
	defer third.Close()
	thirdPort := third.Listener.Addr().(*net.TCPAddr).Port

	main := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inScope.record(r, "X-Api-Key")
		if r.URL.Path == "/local.js" {
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte("var y = 1;"))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><body><script src="/local.js"></script><script src="http://localhost:%d/third.js"></script></body></html>`, thirdPort)
	}))
	defer main.Close()
	// main is served on 127.0.0.1, the third-party script on localhost
	require.True(t, strings.HasPrefix(main.URL, "http://127.0.0.1:"))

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
		CustomHeaders:     []string{"X-Api-Key: secret"},
		OutOfScope:        []string{`/local\.js`},
		OnResult: func(r output.Result) {
			if r.Request != nil && strings.TrimSuffix(r.Request.URL, "/") == main.URL {
				rawMu.Lock()
				rawMain = r.Request.Raw
				rawMu.Unlock()
			}
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	require.NoError(t, crawler.Crawl(main.URL))

	v, ok := inScope.get("/local.js")
	require.True(t, ok, "in-scope script was not requested")
	require.Equal(t, "secret", v, "in-scope request must carry the custom header")

	v, ok = thirdParty.get("/third.js")
	require.True(t, ok, "third-party script was not requested")
	require.Empty(t, v, "custom header leaked to a host outside the crawl scope")

	rawMu.Lock()
	defer rawMu.Unlock()
	require.Contains(t, rawMain, "X-Api-Key: secret", "request dump must show the custom header")
}

// TestCustomHeadersSkipOtherPortOutsideScope loads a script from another port
// of the seed host while the in-scope pattern admits only the seed's port. The
// host matches, but the URL is outside the crawl scope and not on the seed's
// origin, so the -H values must not be sent to it.
func TestCustomHeadersSkipOtherPortOutsideScope(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var main, other seen
	otherSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		other.record(r, "X-Api-Key")
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte("var z = 1;"))
	}))
	defer otherSite.Close()

	mainSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		main.record(r, "X-Api-Key")
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><body><script src="%s/other.js"></script></body></html>`, otherSite.URL)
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
		CustomHeaders:     []string{"X-Api-Key: secret"},
		Scope:             []string{regexp.QuoteMeta(mainSite.URL)},
		OnResult:          func(output.Result) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	require.NoError(t, crawler.Crawl(mainSite.URL))

	v, ok := main.get("/")
	require.True(t, ok, "the seed was not requested")
	require.Equal(t, "secret", v, "the seed request must carry the custom header")

	v, ok = other.get("/other.js")
	require.True(t, ok, "the script on the other port was not requested")
	require.Empty(t, v, "custom header sent to a URL outside the crawl scope")
}
