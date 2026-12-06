package standard

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// an authenticated crawl must not request logout endpoints, even when they are
// camel-cased or named after an identifier such as doLogout
func TestAuthCrawlSkipsLogoutEndpoints(t *testing.T) {
	var mu sync.Mutex
	requested := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested[r.URL.Path] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = fmt.Fprint(w, `<html><body>
				<a href="/doLogout">out</a>
				<a href="/userlogout.php">out</a>
				<a href="/memberSignOut.do">out</a>
				<a href="/profile">profile</a>
				<a href="/blog/logout-best-practices">article</a>
				<a href="/settings?ref=logout-banner">settings</a>
			</body></html>`)
			return
		}
		_, _ = fmt.Fprintf(w, `<html><body><h1>%s</h1></body></html>`, r.URL.Path)
	}))
	t.Cleanup(srv.Close)

	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:        2,
		FieldScope:      "rdn",
		BodyReadSize:    math.MaxInt,
		Timeout:         2,
		Retries:         1,
		Concurrency:     1,
		Parallelism:     1,
		RateLimit:       150,
		Strategy:        "breadth-first",
		Silent:          true,
		AuthCredentials: "user:pass",
		OnResult:        func(output.Result) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.True(t, requested["/profile"], "ordinary links are still crawled")
	require.True(t, requested["/blog/logout-best-practices"], "an article about logout is still crawled")
	require.True(t, requested["/settings"], "a page that only mentions logout in a parameter is still crawled")
	require.False(t, requested["/doLogout"], "doLogout must not be requested")
	require.False(t, requested["/userlogout.php"], "userlogout.php must not be requested")
	require.False(t, requested["/memberSignOut.do"], "memberSignOut.do must not be requested")
}
