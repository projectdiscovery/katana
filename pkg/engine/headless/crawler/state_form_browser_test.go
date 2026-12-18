package crawler

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/graph"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

func TestShortestPathNavigationAcceptsFormOnChangedPage(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	const closedPage = `<!doctype html><html><head><title>app</title></head><body><div id="content"><form id="search" action="/submitted" method="get"><input type="text" name="q"><button type="submit">Go</button></form></div></body></html>`
	const openPage = `<!doctype html><html><head><title>app</title></head><body><div id="dialog" role="dialog"><h2>Welcome</h2><p>Sign in to continue</p><button id="dismiss">Dismiss</button></div><div id="content"><form id="search" action="/submitted" method="get"><input type="text" name="q"><button type="submit">Go</button></form></div></body></html>`
	var mu sync.Mutex
	closed := false
	hits := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		showClosed := closed
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if showClosed {
			_, _ = fmt.Fprint(w, closedPage)
			return
		}
		_, _ = fmt.Fprint(w, openPage)
	}))
	t.Cleanup(server.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	t.Cleanup(func() { l.PutBrowserToPool(page) })
	require.NoError(t, page.Navigate(server.URL+"/"))
	require.NoError(t, page.WaitLoad())

	origin, err := newPageState(page, nil)
	require.NoError(t, err)
	forms, err := page.GetAllForms()
	require.NoError(t, err)
	var recorded *types.HTMLForm
	for _, form := range forms {
		if form.ID == "search" {
			recorded = form
		}
	}
	require.NotNil(t, recorded, "the form was recorded while the dialog was open")
	action := &types.Action{
		Type:     types.ActionTypeFillForm,
		Form:     recorded,
		OriginID: origin.UniqueID,
	}

	// The site answer now lacks the dialog: the same path reaches a state with
	// another hash, while the form itself is still on the page.
	mu.Lock()
	closed = true
	mu.Unlock()

	c := &Crawler{
		logger:     slog.Default(),
		crawlGraph: graph.NewCrawlGraph(),
		options: Options{
			AutomaticFormFill: true,
			PageMaxTimeout:    10 * time.Second,
		},
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))
	origin.OriginID = emptyPageHash
	origin.Depth = 1
	origin.NavigationAction = &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/"}
	require.NoError(t, c.crawlGraph.AddPageState(*origin))

	newPageHash, err := c.tryShortestPathNavigation(context.Background(), action, page, emptyPageHash)
	require.NoError(t, err, "replay accepts the changed page when the recorded form is still there")
	require.Equal(t, origin.UniqueID, newPageHash)
	require.Equal(t, recorded.XPath, action.Form.XPath, "the action keeps the form locators of its saved state")

	require.NoError(t, c.dispatchCrawlAction(context.Background(), action, page, true))
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return hits["/submitted"] > 0
	}, 5*time.Second, 50*time.Millisecond, "the form still submits on the changed page")

	// The saved locators still work when the origin page is served again.
	mu.Lock()
	closed = false
	mu.Unlock()
	require.NoError(t, page.Navigate(server.URL+"/"))
	require.NoError(t, page.WaitLoad())
	require.NoError(t, c.dispatchCrawlAction(context.Background(), action, page, true))
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return hits["/submitted"] > 1
	}, 5*time.Second, 50*time.Millisecond, "the saved form submits again from the origin page")
}
