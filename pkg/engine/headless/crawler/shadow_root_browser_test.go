package crawler

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adrianbrad/queue"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/graph"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// TestLinkInsideAShadowRootIsFollowed covers a page built out of components:
// the only link it carries lives in an open shadow root, where a document
// query never finds it, so the crawl used to finish without it.
func TestLinkInsideAShadowRootIsFollowed(t *testing.T) {
	chromium := chromiumForTests(t)

	const seedPage = `<!doctype html><html><body>
		<div id="host"></div>
		<script>
			const root = document.getElementById('host').attachShadow({mode: 'open'});
			root.innerHTML = '<a id="inside" href="/shadow-only">only link</a>';
		</script>
	</body></html>`
	const insidePage = `<!doctype html><html><body><p>reached through the shadow root</p></body></html>`

	var shadowHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, seedPage)
		case "/shadow-only":
			shadowHits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, insidePage)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	allow := func(string) bool { return true }
	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath:   chromium,
		MaxBrowsers:    1,
		NoSandbox:      true,
		ScopeValidator: allow,
	})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)

	c := &Crawler{
		logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		launcher:      l,
		crawlQueue:    queue.NewLinked([]*types.Action{}),
		crawlGraph:    graph.NewCrawlGraph(),
		uniqueActions: make(map[string]struct{}),
		similarLinks:  make(map[string]struct{}),
		options: Options{
			PageMaxTimeout: 10 * time.Second,
			ScopeValidator: allow,
		},
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))

	ctx := context.Background()
	originalPage := page.CurrentPage()
	page.SetPage(originalPage.Context(ctx))
	seed := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/", OriginID: emptyPageHash}
	require.NoError(t, c.crawlFn(ctx, seed, page, originalPage))

	var queued []string
	for {
		nav, err := c.crawlQueue.Get()
		if err != nil {
			break
		}
		if nav.Input != "" {
			queued = append(queued, nav.Input)
		}
	}
	require.Contains(t, queued, server.URL+"/shadow-only", "the link inside the shadow root must be queued, got %v", queued)
}

// TestButtonInsideAShadowRootIsClicked covers the other half of the collection:
// a control inside an open shadow root has no XPath from the document, so it is
// clicked through the path the collector recorded, and the request its handler
// makes still reaches the server.
func TestButtonInsideAShadowRootIsClicked(t *testing.T) {
	chromium := chromiumForTests(t)

	const seedPage = `<!doctype html><html><body>
		<div id="host"></div>
		<script>
			const root = document.getElementById('host').attachShadow({mode: 'open'});
			root.innerHTML = '<button id="act">act</button>';
			root.getElementById('act').addEventListener('click', () => {
				fetch('/shadow-click');
			});
		</script>
	</body></html>`

	var clickHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, seedPage)
		case "/shadow-click":
			clickHits.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			_, _ = fmt.Fprint(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	allow := func(string) bool { return true }
	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath:   chromium,
		MaxBrowsers:    1,
		NoSandbox:      true,
		ScopeValidator: allow,
	})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)

	c := &Crawler{
		logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		launcher:      l,
		crawlQueue:    queue.NewLinked([]*types.Action{}),
		crawlGraph:    graph.NewCrawlGraph(),
		uniqueActions: make(map[string]struct{}),
		similarLinks:  make(map[string]struct{}),
		options: Options{
			PageMaxTimeout: 10 * time.Second,
			ScopeValidator: allow,
		},
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))

	ctx := context.Background()
	originalPage := page.CurrentPage()
	page.SetPage(originalPage.Context(ctx))
	seed := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/", OriginID: emptyPageHash}
	require.NoError(t, c.crawlFn(ctx, seed, page, originalPage))

	var clicked bool
	for {
		nav, err := c.crawlQueue.Get()
		if err != nil {
			break
		}
		if nav.Type != types.ActionTypeLeftClick || nav.Element == nil {
			continue
		}
		require.True(t, nav.Element.ShadowRoot, "the only control on the page is inside the shadow root")
		require.NotEmpty(t, nav.Element.ShadowPath, "a shadow element must carry the path back to it")
		require.NoError(t, c.dispatchCrawlAction(ctx, nav, page, false))
		clicked = true
	}
	require.True(t, clicked, "the control inside the shadow root must be offered as an action")
	require.GreaterOrEqual(t, clickHits.Load(), int32(1), "the click must reach the page handler")
}
