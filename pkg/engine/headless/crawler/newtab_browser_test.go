package crawler

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adrianbrad/queue"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/graph"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// TestFormSubmitInANewTabIsFollowed covers a form whose result opens in another
// tab: the destination has to be crawled, and the tab must not be left open
// over the page the crawl keeps working on.
func TestFormSubmitInANewTabIsFollowed(t *testing.T) {
	chromium := chromiumForTests(t)

	const seedPage = `<!doctype html><html><body>
		<form id="search" action="/opened" method="get" target="_blank">
			<input type="text" name="q" value="katana">
			<button type="submit">Go</button>
		</form>
	</body></html>`
	const openedPage = `<!doctype html><html><body><a href="/inside">inside</a></body></html>`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, seedPage)
		case "/opened":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, openedPage)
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
			AutomaticFormFill: true,
			PageMaxTimeout:    10 * time.Second,
			ScopeValidator:    allow,
		},
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))

	ctx := context.Background()
	originalPage := page.CurrentPage()
	page.SetPage(originalPage.Context(ctx))
	// the form action is dispatched here rather than crawled: crawlFn hands the
	// page back to the pool when it returns, and the pool closes every tab the
	// page did not open, which would hide a popup this code left open
	require.NoError(t, page.Navigate(server.URL+"/"))
	require.NoError(t, page.WaitLoad())
	forms, err := page.GetAllForms()
	require.NoError(t, err)
	require.Len(t, forms, 1)
	require.NoError(t, c.dispatchCrawlAction(ctx, &types.Action{Type: types.ActionTypeFillForm, Form: forms[0]}, page, true))

	var queued []string
	for {
		nav, err := c.crawlQueue.Get()
		if err != nil {
			break
		}
		queued = append(queued, nav.Input)
	}
	pages, err := page.Browser.Pages()
	require.NoError(t, err)
	require.Len(t, pages, 1, "the tab the form opened must be closed again")

	var opened string
	for _, target := range queued {
		if strings.HasPrefix(target, server.URL+"/opened") {
			opened = target
			break
		}
	}
	require.NotEmpty(t, opened, "the destination of a form opened in a new tab must be queued, got %v", queued)

}

// TestFormSubmitInANewTabIsFollowedAtTheDepthLimit is the case the depth matters
// in: a same-tab submit from a depth-1 page is loaded and recorded under -d 1,
// so the same form with target=_blank has to reach the queue under -d 1 too
// instead of being dropped at pop time.
func TestFormSubmitInANewTabIsFollowedAtTheDepthLimit(t *testing.T) {
	chromium := chromiumForTests(t)

	const seedPage = `<!doctype html><html><body>
		<form id="search" action="/opened" method="get" target="_blank">
			<input type="text" name="q" value="katana">
			<button type="submit">Go</button>
		</form>
	</body></html>`
	const openedPage = `<!doctype html><html><body><a href="/inside">inside</a></body></html>`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, seedPage)
		case "/opened":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, openedPage)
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
			AutomaticFormFill: true,
			PageMaxTimeout:    10 * time.Second,
			ScopeValidator:    allow,
			MaxDepth:          1,
		},
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))

	ctx := context.Background()
	originalPage := page.CurrentPage()
	page.SetPage(originalPage.Context(ctx))
	// the form action is queued at the depth limit, so the destination it opens
	// in a new tab has to reach the queue at that same depth
	seed := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/", OriginID: emptyPageHash}
	require.NoError(t, c.crawlFn(ctx, seed, page, originalPage))

	var queued []string
	for {
		nav, err := c.crawlQueue.Get()
		if err != nil {
			break
		}
		queued = append(queued, nav.Input)
	}

	var opened string
	for _, target := range queued {
		if strings.HasPrefix(target, server.URL+"/opened") {
			opened = target
			break
		}
	}
	require.NotEmpty(t, opened, "a form opened in a new tab at the depth limit must be queued like a same-tab submit, got %v", queued)
}

// TestClickThatOpensATabIsFollowed covers the other action that can open one: a
// button whose handler calls window.open.
func TestClickThatOpensATabIsFollowed(t *testing.T) {
	chromium := chromiumForTests(t)

	const seedPage = `<!doctype html><html><body>
		<button id="go" onclick="window.open('/opened','_blank')">Go</button>
	</body></html>`
	const openedPage = `<!doctype html><html><body><a href="/inside">inside</a></body></html>`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, seedPage)
		case "/opened":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, openedPage)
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
	require.NoError(t, page.Navigate(server.URL+"/"))
	element, err := page.GetElementFromXpath(`//*[@id="go"]`)
	require.NoError(t, err)

	action := &types.Action{Type: types.ActionTypeLeftClick, Element: element}
	require.NoError(t, c.dispatchCrawlAction(context.Background(), action, page, true))

	var queued []string
	for {
		nav, err := c.crawlQueue.Get()
		if err != nil {
			break
		}
		queued = append(queued, nav.Input)
	}
	pages, err := page.Browser.Pages()
	require.NoError(t, err)
	require.Len(t, pages, 1, "the tab the click opened must be closed again")

	var opened string
	for _, target := range queued {
		if strings.HasPrefix(target, server.URL+"/opened") {
			opened = target
			break
		}
	}
	require.NotEmpty(t, opened, "the destination a click opened in a new tab must be queued, got %v", queued)
}
