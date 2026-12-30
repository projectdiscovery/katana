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

	"github.com/adrianbrad/queue"
	"github.com/happyhackingspace/dit"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/graph"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/stretchr/testify/require"
)

// TestEagerFormDestinationAutoLogin pins that the page an eager form submit
// lands on runs auto-login before its state is captured, like the queued form
// path did through its own crawlFn.
func TestEagerFormDestinationAutoLogin(t *testing.T) {
	chromium := chromiumForTests(t)
	classifier, err := dit.New()
	require.NoError(t, err)

	const seedPage = `<!doctype html><html><body>
		<form id="search" action="/protected" method="get">
			<input type="text" name="q">
			<button type="submit">Go</button>
		</form>
	</body></html>`
	const loginPage = `<!doctype html><html><body>
		<h1>Sign in</h1>
		<form id="login-form" method="POST" action="/login">
			<label>Email <input id="email" name="email" type="email" aria-label="Email" /></label>
			<label>Password <input id="password" name="password" type="password" aria-label="Password" /></label>
			<button id="submit" type="submit" aria-label="Sign in">Sign in</button>
		</form>
	</body></html>`
	const landingPage = `<!doctype html><html><body>
		<a href="/secret">secret</a>
	</body></html>`

	var loginPosts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, seedPage)
		case "/protected":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, loginPage)
		case "/login":
			if r.Method != http.MethodPost {
				http.NotFound(w, r)
				return
			}
			loginPosts.Add(1)
			_ = r.ParseForm()
			if r.FormValue("email") != "tester@katana.test" || r.FormValue("password") != "katana-rocks" {
				http.Error(w, "invalid credentials", http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/landing", http.StatusFound)
		case "/landing":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, landingPage)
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
			PageMaxTimeout:    pageWait,
			AuthUsername:      "tester@katana.test",
			AuthPassword:      "katana-rocks",
			DitClassifier:     classifier,
			ScopeValidator:    allow,
		},
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))

	ctx := context.Background()
	originalPage := page.CurrentPage()
	page.SetPage(originalPage.Context(ctx))
	seed := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/", OriginID: emptyPageHash}
	require.NoError(t, c.crawlFn(ctx, seed, page, originalPage))

	require.True(t, c.loggedIn, "auto-login must run on the eager submit destination")
	require.GreaterOrEqual(t, loginPosts.Load(), int32(1), "auto-login must submit the login form")

	var hrefs []string
	for {
		nav, err := c.crawlQueue.Get()
		if err != nil {
			break
		}
		if nav.Element != nil && nav.Element.Attributes["href"] != "" {
			hrefs = append(hrefs, nav.Element.Attributes["href"])
		}
	}
	require.Contains(t, hrefs, "/secret", "the post-login landing page's link must be discovered")
}

// TestEagerFormSubmitResolvesRoutesBeforeLaterFormNavigation pins that a
// non-navigating eager submit drains its script routes against the origin page
// before the next form can navigate. Otherwise the destination walk consumes
// those pending routes and attributes them to the page it landed on.
func TestEagerFormSubmitResolvesRoutesBeforeLaterFormNavigation(t *testing.T) {
	chromium := chromiumForTests(t)

	const seedPage = `<!doctype html><html><body>
		<form id="first" action="/app/" method="get">
			<input type="text" name="q">
			<button type="submit">Go</button>
		</form>
		<form id="second" onsubmit="event.preventDefault(); var s = document.createElement('script'); s.src = '/app.js'; document.body.appendChild(s);">
			<input type="text" name="x">
			<button type="submit">Load</button>
		</form>
	</body></html>`
	const destinationPage = `<!doctype html><html><body><a href="/about">about</a></body></html>`
	const appScript = `[{path:"settings",component:Settings}]`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, seedPage)
		case "/app/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, destinationPage)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = fmt.Fprint(w, appScript)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	var c *Crawler
	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath: chromium,
		MaxBrowsers:  1,
		NoSandbox:    true,
		// the launcher reads the response body on its own budget, so it needs
		// the same one the crawler is given: its fallback is 15s, which would
		// cut a slow script off before the callback sees it
		PageMaxTimeout: pageWait,
		ScopeValidator: func(string) bool {
			return true
		},
		RequestCallback: func(result *output.Result) {
			if c != nil {
				c.spaRoutes.collect(result, nil)
			}
		},
	})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)

	c = &Crawler{
		logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		launcher:      l,
		crawlQueue:    queue.NewLinked([]*types.Action{}),
		crawlGraph:    graph.NewCrawlGraph(),
		uniqueActions: make(map[string]struct{}),
		similarLinks:  make(map[string]struct{}),
		options: Options{
			AutomaticFormFill: true,
			PageMaxTimeout:    pageWait,
		},
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))

	ctx := context.Background()
	originalPage := page.CurrentPage()
	page.SetPage(originalPage.Context(ctx))
	seed := &types.Action{Type: types.ActionTypeLoadURL, Input: server.URL + "/", OriginID: emptyPageHash}
	require.NoError(t, c.crawlFn(ctx, seed, page, originalPage))

	var seedID string
	for _, id := range c.crawlGraph.GetVertices() {
		state, err := c.crawlGraph.GetPageState(id)
		require.NoError(t, err)
		if state.URL == server.URL+"/" {
			seedID = id
		}
	}
	require.NotEmpty(t, seedID)

	queued := make(map[string]*types.Action)
	for {
		nav, err := c.crawlQueue.Get()
		if err != nil {
			break
		}
		queued[nav.Input] = nav
	}
	route, ok := queued[server.URL+"/settings"]
	require.True(t, ok, "the non-navigating submit's route must resolve against the origin page")
	require.Equal(t, seedID, route.OriginID, "the route must keep the origin page as its source")
	require.NotContains(t, queued, server.URL+"/app/settings",
		"the later submitting form's destination must not claim the earlier submit's route")
	require.Empty(t, c.spaRoutes.drain(), "the origin submit's route must not stay pending for the destination walk")
}
