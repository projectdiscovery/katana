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
