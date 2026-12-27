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

// TestEagerFormSubmitKeepsDestinationEdgeAndFiltersItsLinks pins two properties
// of the eager form-submit path of crawlFn:
//   - the pre-submit page state is recorded before the eager forms run. The
//     destination walk inserts the post-submit vertex during the walk, and a
//     vertex that already exists is never re-edged, so recording the origin
//     only after the walk lost the submit edge for good and left the
//     destination unreachable from the root. An eager failure must not lose
//     the origin either, or every link already queued for the page has an
//     OriginID nothing resolves.
//   - the destination walk enqueues its links through the same guards ordinary
//     discovery uses, so a submit landing on a paginated listing does not
//     enqueue every page of it past the -fsu key the crawl configured.
func TestEagerFormSubmitKeepsDestinationEdgeAndFiltersItsLinks(t *testing.T) {
	chromium := chromiumForTests(t)

	const seedPage = `<!doctype html><html><body>
		<form id="search" action="/dashboard" method="get">
			<input type="text" name="q">
			<button type="submit">Go</button>
		</form>
	</body></html>`
	const dashboardPage = `<!doctype html><html><body>
		<a href="/about">about</a>
		<a href="/list?page=1">page 1</a>
		<a href="/list?page=2">page 2</a>
	</body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, seedPage)
		case "/dashboard":
			_, _ = fmt.Fprint(w, dashboardPage)
		default: // the listing pages stay unvisited: the crawl only queues them
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath: chromium,
		MaxBrowsers:  1,
		NoSandbox:    true,
		// FindNavigations filters links through the launcher's scope
		// validator, which the engine wires in production
		ScopeValidator: func(string) bool { return true },
	})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	// crawlFn returns the page to the pool itself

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
			// one similar-URL key per path: the two listing pages share it,
			// so only the first one the walk sees is enqueued
			URLFingerprint: func(rawURL string) string {
				if i := strings.IndexByte(rawURL, '?'); i >= 0 {
					return rawURL[:i]
				}
				return rawURL
			},
		},
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))

	ctx := context.Background()
	originalPage := page.CurrentPage()
	page.SetPage(originalPage.Context(ctx))
	seed := &types.Action{
		Type:     types.ActionTypeLoadURL,
		Input:    server.URL + "/",
		OriginID: emptyPageHash,
	}
	require.NoError(t, c.crawlFn(ctx, seed, page, originalPage))

	// the post-submit destination is a graph vertex...
	var destinationID string
	for _, id := range c.crawlGraph.GetVertices() {
		state, err := c.crawlGraph.GetPageState(id)
		require.NoError(t, err)
		if strings.HasPrefix(state.URL, server.URL+"/dashboard") {
			destinationID = id
		}
	}
	require.NotEmpty(t, destinationID, "the post-submit destination must be recorded as a graph vertex")

	// ...and the submit edge keeps it reachable from the root
	steps, err := c.crawlGraph.ShortestPath(emptyPageHash, destinationID)
	require.NoError(t, err, "the destination must be reachable from the root through the submit edge")
	require.Len(t, steps, 2, "the replay path is the seed load plus the form submit")
	require.Equal(t, types.ActionTypeLoadURL, steps[0].Type)
	require.Equal(t, types.ActionTypeFillForm, steps[1].Type)

	// the destination links went through the enqueue guards ordinary
	// discovery applies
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
	require.ElementsMatch(t, []string{"/about", "/list?page=1"}, hrefs,
		"the first listing page is enqueued and the similar second one is filtered")
}

// TestEagerFormSubmitWalksSameUrlDestination pins the document-change half of
// the drift check: a form POSTing to the same URL whose response replaces the
// document (a POST result page, a dashboard behind a login) keeps
// infoURL == pageState.URL, so a URL-only check never walks it and its links go
// undiscovered. The queued path explored these through the crawlFn that ran
// the action, so a changed document state drifts the eager loop the same way.
func TestEagerFormSubmitWalksSameUrlDestination(t *testing.T) {
	chromium := chromiumForTests(t)

	const seedPage = `<!doctype html><html><body>
		<form action="" method="post">
			<input type="text" name="q">
			<button type="submit">Go</button>
		</form>
	</body></html>`
	const dashboardPage = `<!doctype html><html><body>
		<a href="/about">about</a>
	</body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost || r.URL.Path != "/" {
			_, _ = fmt.Fprint(w, dashboardPage)
			return
		}
		_, _ = fmt.Fprint(w, seedPage)
	}))
	t.Cleanup(server.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath: chromium,
		MaxBrowsers:  1,
		NoSandbox:    true,
		// FindNavigations filters links through the launcher's scope
		// validator, which the engine wires in production
		ScopeValidator: func(string) bool { return true },
	})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	// crawlFn returns the page to the pool itself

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
		},
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))

	ctx := context.Background()
	originalPage := page.CurrentPage()
	page.SetPage(originalPage.Context(ctx))
	seed := &types.Action{
		Type:     types.ActionTypeLoadURL,
		Input:    server.URL + "/",
		OriginID: emptyPageHash,
	}
	require.NoError(t, c.crawlFn(ctx, seed, page, originalPage))

	// the POST result is a new document state at the same URL: a graph vertex
	// distinct from the seed state
	var states []*types.PageState
	for _, id := range c.crawlGraph.GetVertices() {
		state, err := c.crawlGraph.GetPageState(id)
		require.NoError(t, err)
		if state.URL == server.URL+"/" {
			states = append(states, state)
		}
	}
	require.Len(t, states, 2, "the seed state and the post-submit document must both be recorded")

	// the post-submit state is reachable from the root through the submit edge
	walked := false
	for _, state := range states {
		steps, err := c.crawlGraph.ShortestPath(emptyPageHash, state.UniqueID)
		require.NoError(t, err)
		if len(steps) == 2 && steps[1].Type == types.ActionTypeFillForm {
			walked = true
		}
	}
	require.True(t, walked, "the same-URL post-submit destination must be reachable through the submit edge")

	// the destination's link was discovered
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
	require.ElementsMatch(t, []string{"/about"}, hrefs,
		"the post-submit document's links must be discovered and queued")
}

// TestEagerFormSubmitWalksRewrittenDocument pins the attribute-rewrite half of
// the drift check. The state normalizer strips attributes, href among them, so
// a same-URL response that only turns an empty href into a real one keeps the
// same state ID: the URL check and the state check both pass, yet the page now
// has a link discovery never saw. The walk then runs on the rewritten document
// while the remaining forms stay put - their locators resolve on an unchanged
// element structure.
func TestEagerFormSubmitWalksRewrittenDocument(t *testing.T) {
	chromium := chromiumForTests(t)

	// the anchor text is identical in both versions: only the href changes,
	// so the normalized state ID stays the same across the submit
	const seedPage = `<!doctype html><html><body>
		<form action="" method="post">
			<input type="text" name="q">
			<button type="submit">Go</button>
		</form>
		<a href="">about</a>
	</body></html>`
	const rewrittenPage = `<!doctype html><html><body>
		<form action="" method="post">
			<input type="text" name="q">
			<button type="submit">Go</button>
		</form>
		<a href="/about">about</a>
	</body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.Method == http.MethodPost {
			_, _ = fmt.Fprint(w, rewrittenPage)
			return
		}
		_, _ = fmt.Fprint(w, seedPage)
	}))
	t.Cleanup(server.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath:   chromium,
		MaxBrowsers:    1,
		NoSandbox:      true,
		ScopeValidator: func(string) bool { return true },
	})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	// crawlFn returns the page to the pool itself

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
		},
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))

	ctx := context.Background()
	originalPage := page.CurrentPage()
	page.SetPage(originalPage.Context(ctx))
	seed := &types.Action{
		Type:     types.ActionTypeLoadURL,
		Input:    server.URL + "/",
		OriginID: emptyPageHash,
	}
	require.NoError(t, c.crawlFn(ctx, seed, page, originalPage))

	// the rewritten href is discovered even though neither the URL nor the
	// normalized state changed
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
	require.ElementsMatch(t, []string{"/about"}, hrefs,
		"the href the response wrote in must be discovered and queued")
}

// TestEagerFormSubmitScrollsLazyDestination pins the lazy-content pass of the
// destination walk: a form whose submit lands on a page that reveals its links
// only on scroll loses them without the reveal step crawlFn runs before its own
// discovery.
func TestEagerFormSubmitScrollsLazyDestination(t *testing.T) {
	chromium := chromiumForTests(t)

	const seedPage = `<!doctype html><html><body>
		<form action="/dashboard" method="get">
			<input type="text" name="q">
			<button type="submit">Go</button>
		</form>
	</body></html>`
	const dashboardPage = `<!doctype html><html><head><style>body { height: 4000px; }</style></head><body>
		<script>
			window.addEventListener("scroll", function () {
				if (!document.getElementById("lz")) {
					document.body.insertAdjacentHTML("beforeend", '<a id="lz" href="/lazy">lazy</a>');
				}
			});
		</script>
	</body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = fmt.Fprint(w, seedPage)
			return
		}
		_, _ = fmt.Fprint(w, dashboardPage)
	}))
	t.Cleanup(server.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath:   chromium,
		MaxBrowsers:    1,
		NoSandbox:      true,
		ScopeValidator: func(string) bool { return true },
	})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	// crawlFn returns the page to the pool itself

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
			MaxScrollSteps:    5,
		},
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))

	ctx := context.Background()
	originalPage := page.CurrentPage()
	page.SetPage(originalPage.Context(ctx))
	seed := &types.Action{
		Type:     types.ActionTypeLoadURL,
		Input:    server.URL + "/",
		OriginID: emptyPageHash,
	}
	require.NoError(t, c.crawlFn(ctx, seed, page, originalPage))

	// the scroll-revealed link of the destination is discovered and queued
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
	require.ElementsMatch(t, []string{"/lazy"}, hrefs,
		"the link the destination reveals on scroll must be discovered and queued")
}
