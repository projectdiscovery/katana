package headless_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler"
	"github.com/stretchr/testify/require"
)

// Each app calls /api/<route> when a route renders, and no link on the page
// names a route, so only the route config in app.js leads the crawler there.
const hashRoutedApp = `<!doctype html><html><head><title>app</title><script src="/app.js"></script></head><body><div id="view"></div><script>
function render() { var r = location.hash.slice(2); document.getElementById("view").textContent = r; if (r) fetch("/api/" + r); }
if (!location.hash) location.hash = "#/";
addEventListener("hashchange", render);
render();
</script></body></html>`

const historyRoutedApp = `<!doctype html><html><head><title>app</title><base href="/app/"><script src="/app/app.js"></script></head><body><script>
fetch("/api" + location.pathname);
</script></body></html>`

func TestE2E_Crawl_VisitsSPARouterRoutes(t *testing.T) {
	skipIfNoBrowser(t)

	crawl := func(t *testing.T, handler http.HandlerFunc, start string) map[string]int {
		var mu sync.Mutex
		hits := map[string]int{}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits[r.URL.Path]++
			mu.Unlock()
			handler(w, r)
		}))
		t.Cleanup(server.Close)

		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		c, err := crawler.New(crawler.Options{
			Context:          ctx,
			MaxBrowsers:      1,
			MaxDepth:         2,
			MaxCrawlDuration: 3 * time.Minute,
			PageMaxTimeout:   15 * time.Second,
			NoSandbox:        true,
			Logger:           slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
			ScopeValidator:   func(u string) bool { return strings.HasPrefix(u, server.URL) },
		})
		require.NoError(t, err)
		t.Cleanup(c.Close)
		require.NoError(t, c.Crawl(server.URL+start))

		mu.Lock()
		defer mu.Unlock()
		return hits
	}

	t.Run("hash routing", func(t *testing.T) {
		hits := crawl(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				w.Header().Set("Content-Type", "text/html")
				_, _ = fmt.Fprint(w, hashRoutedApp)
			case "/app.js":
				w.Header().Set("Content-Type", "application/javascript")
				_, _ = fmt.Fprint(w, `var routes=[{path:"secret",component:A},{path:"settings",component:B,children:[{path:"keys",component:C}]},{path:"user/:id",component:D}];`)
			}
		}, "/")
		for _, path := range []string{"/api/secret", "/api/settings", "/api/settings/keys"} {
			require.Positive(t, hits[path], "route %s was never visited, hits=%v", path, hits)
		}
	})

	t.Run("history routing under a base href", func(t *testing.T) {
		hits := crawl(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/app/app.js":
				w.Header().Set("Content-Type", "application/javascript")
				_, _ = fmt.Fprint(w, `const router=createRouter({routes:[{path:"/",name:"home",component:H},{path:"/hidden",name:"hidden",component:X}]});`)
			case strings.HasPrefix(r.URL.Path, "/app/"):
				w.Header().Set("Content-Type", "text/html")
				_, _ = fmt.Fprint(w, historyRoutedApp)
			}
		}, "/app/")
		require.Positive(t, hits["/api/app/hidden"], "route /hidden was never visited, hits=%v", hits)
	})
}
