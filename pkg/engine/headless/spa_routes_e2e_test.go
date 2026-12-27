package headless_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler"
	"github.com/projectdiscovery/katana/pkg/engine/headless/graph"
	"github.com/stretchr/testify/require"
)

// Each app calls /api/<route> when a route renders, and no link on the page
// names a route, so only the route config in app.js leads the crawler there.
// The hash app renders a different DOM per route, as a real view does, so each
// route is a state of its own.
const hashRoutedApp = `<!doctype html><html><head><title>app</title><script src="/app.js"></script></head><body><div id="view"></div><script>
function render() { var r = location.hash.slice(2); document.getElementById("view").innerHTML = "<p></p>".repeat(r.length); if (r) fetch("/api/" + r); }
if (!location.hash) location.hash = "#/";
addEventListener("hashchange", render);
render();
</script></body></html>`

const historyRoutedApp = `<!doctype html><html><head><title>app</title><base href="/app/"><script src="/app/app.js"></script></head><body><script>
fetch("/api" + location.pathname);
</script></body></html>`

func TestE2E_Crawl_VisitsSPARouterRoutes(t *testing.T) {
	skipIfNoBrowser(t)

	crawl := func(t *testing.T, handler http.HandlerFunc, start string) (map[string]int, *graph.CrawlGraph) {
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
		return maps.Clone(hits), c.GetCrawlGraph()
	}

	t.Run("hash routing", func(t *testing.T) {
		hits, crawlGraph := crawl(t, func(w http.ResponseWriter, r *http.Request) {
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

		// a route page is replayed with one load, not every URL loaded before it
		blank := fmt.Sprintf("%x", sha256.Sum256(nil))
		routePages := 0
		for _, id := range crawlGraph.GetVertices() {
			state, err := crawlGraph.GetPageState(id)
			if err != nil || state.NavigationAction == nil || !strings.Contains(state.NavigationAction.Input, "#/settings") {
				continue
			}
			routePages++
			replay, err := crawlGraph.ShortestPath(blank, id)
			require.NoError(t, err)
			require.Len(t, replay, 1, "replay to %s: %v", state.URL, replay)
		}
		require.Positive(t, routePages)
	})

	t.Run("history routing under a base href", func(t *testing.T) {
		hits, _ := crawl(t, func(w http.ResponseWriter, r *http.Request) {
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

	t.Run("history routing without a base element", func(t *testing.T) {
		hits, _ := crawl(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/app.js":
				w.Header().Set("Content-Type", "application/javascript")
				_, _ = fmt.Fprint(w, `const router=createRouter({routes:[{path:"/",name:"home",component:H},{path:"/hidden",name:"hidden",component:X}]});`)
			default:
				w.Header().Set("Content-Type", "text/html")
				_, _ = fmt.Fprint(w, strings.Replace(strings.Replace(historyRoutedApp, `<base href="/app/">`, "", 1), "/app/app.js", "/app.js", 1))
			}
		}, "/users/42")
		require.Positive(t, hits["/api/hidden"], "route /hidden was never visited from the origin, hits=%v", hits)
		require.Zero(t, hits["/api/users/hidden"], "route /hidden was resolved against the page path")
	})

	t.Run("history routing under a subpath without a base element", func(t *testing.T) {
		hits, _ := crawl(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/app/assets/index.js":
				w.Header().Set("Content-Type", "application/javascript")
				_, _ = fmt.Fprint(w, `const router=createRouter({history:createWebHistory("/app/"),routes:[{path:"/",name:"home",component:H},{path:"/hidden",name:"hidden",component:X}]});`)
			case strings.HasPrefix(r.URL.Path, "/app/"):
				w.Header().Set("Content-Type", "text/html")
				_, _ = fmt.Fprint(w, strings.Replace(strings.Replace(historyRoutedApp, `<base href="/app/">`, "", 1), "/app/app.js", "/app/assets/index.js", 1))
			}
		}, "/app/users/42")
		require.Positive(t, hits["/api/app/hidden"], "route /hidden was never visited under the app's subpath, hits=%v", hits)
		require.Zero(t, hits["/api/hidden"], "route /hidden was resolved against the origin")
		require.Zero(t, hits["/hidden"], "the rejected origin route was still loaded, hits=%v", hits)
	})
}
