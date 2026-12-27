package crawler

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adrianbrad/queue"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/graph"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/stretchr/testify/require"
)

// newEagerFormCrawler builds a crawler over its own launcher for a test that
// calls crawlFn directly, with the blank root state recorded. The launcher
// lets every navigation through, so only the crawler's own options judge the
// scope.
func newEagerFormCrawler(t *testing.T, opts Options) (*Crawler, *browser.BrowserPage) {
	t.Helper()
	chromium := chromiumForTests(t)

	var c *Crawler
	l, err := browser.NewLauncher(browser.LauncherOptions{
		ChromiumPath:   chromium,
		MaxBrowsers:    1,
		NoSandbox:      true,
		ScopeValidator: func(string) bool { return true },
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

	opts.AutomaticFormFill = true
	if opts.PageMaxTimeout == 0 {
		opts.PageMaxTimeout = 10 * time.Second
	}
	c = &Crawler{
		logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		launcher:      l,
		crawlQueue:    queue.NewLinked([]*types.Action{}),
		crawlGraph:    graph.NewCrawlGraph(),
		uniqueActions: make(map[string]struct{}),
		similarLinks:  make(map[string]struct{}),
		options:       opts,
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))
	return c, page
}

func runSeed(ctx context.Context, c *Crawler, page *browser.BrowserPage, seedURL string) error {
	originalPage := page.CurrentPage()
	page.SetPage(originalPage.Context(ctx))
	seed := &types.Action{Type: types.ActionTypeLoadURL, Input: seedURL, OriginID: emptyPageHash}
	return c.crawlFn(ctx, seed, page, originalPage)
}

func graphURLs(t *testing.T, c *Crawler) []string {
	t.Helper()
	var urls []string
	for _, id := range c.crawlGraph.GetVertices() {
		state, err := c.crawlGraph.GetPageState(id)
		require.NoError(t, err)
		urls = append(urls, state.URL)
	}
	return urls
}

// A form whose button stays disabled cannot be submitted, but the page it sits
// on loaded and its links were queued. Twelve such pages in a row must not
// stop the crawl at the default -max-failure-count of 10.
func TestCrawlVisitsPagesWhoseFormsCannotBeSubmitted(t *testing.T) {
	chromium := chromiumForTests(t)

	const pages = 12
	var mu sync.Mutex
	visited := map[int]bool{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n int
		if _, err := fmt.Sscanf(r.URL.Path, "/p/%d", &n); err != nil || n < 0 || n >= pages {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		visited[n] = true
		mu.Unlock()
		next := ""
		if n+1 < pages {
			next = fmt.Sprintf(`<a href="/p/%d">next</a>`, n+1)
		}
		w.Header().Set("Content-Type", "text/html")
		// every form differs, so each page dispatches its own
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body>
			%s
			<form id="f%d" action="/submit/%d" method="post">
				<input type="text" name="q%d">
				<button type="submit" disabled>Send</button>
			</form>
		</body></html>`, next, n, n, n)
	}))
	t.Cleanup(server.Close)

	c, err := New(Options{
		ChromiumPath:      chromium,
		MaxBrowsers:       1,
		NoSandbox:         true,
		PageMaxTimeout:    10 * time.Second,
		AutomaticFormFill: true,
		MaxFailureCount:   10,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
		ScopeValidator: func(u string) bool {
			return strings.HasPrefix(u, server.URL)
		},
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	require.NoError(t, c.Crawl(server.URL+"/p/0"))

	mu.Lock()
	defer mu.Unlock()
	for n := 0; n < pages; n++ {
		require.Truef(t, visited[n], "page %d must be visited: a form that cannot be submitted is not a failed page", n)
	}
}

// One form that cannot be submitted does not undo the page or another form of
// it that was submitted: crawlFn reports the page as crawled and the submitted
// form's destination is recorded.
func TestEagerFormFailureKeepsPageAndOtherSubmit(t *testing.T) {
	const seedPage = `<!doctype html><html><body>
		<form id="search" action="/result" method="get">
			<input type="text" name="q">
			<button type="submit">Go</button>
		</form>
		<form id="locked" action="/locked" method="post">
			<input type="text" name="x">
			<button type="submit" disabled>Send</button>
		</form>
	</body></html>`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, seedPage)
		case "/result":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><a href="/about">about</a></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	c, page := newEagerFormCrawler(t, Options{})
	// reverse DOM order: the locked form fails first, then the search form
	// submits and navigates
	require.NoError(t, runSeed(context.Background(), c, page, server.URL+"/"))

	var sawResult bool
	for _, u := range graphURLs(t, c) {
		if strings.HasPrefix(u, server.URL+"/result") {
			sawResult = true
		}
	}
	require.True(t, sawResult, "the submitted form's destination must be recorded")
}

// A page whose only form cannot be submitted still counts as crawled.
func TestEagerFormFailureOnlyFormReturnsNil(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<a href="/about">about</a>
			<form id="locked" action="/locked" method="post">
				<input type="text" name="x">
				<button type="submit" disabled>Send</button>
			</form>
		</body></html>`)
	}))
	t.Cleanup(server.Close)

	c, page := newEagerFormCrawler(t, Options{})
	require.NoError(t, runSeed(context.Background(), c, page, server.URL+"/"))
	require.Contains(t, graphURLs(t, c), server.URL+"/", "the page itself is recorded")
	require.Positive(t, c.crawlQueue.Size(), "the page's links stay queued")
}

// A crawl cancelled while the eager forms run stops trying them and reports
// the cancellation.
func TestEagerFormCancelledContextIsReturned(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form id="a" action="/a" method="get"><input type="text" name="a"><button type="submit">A</button></form>
			<form id="b" action="/b" method="get"><input type="text" name="b"><button type="submit">B</button></form>
		</body></html>`)
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var waits atomic.Int32
	c, page := newEagerFormCrawler(t, Options{
		WaitRequest: func(waitCtx context.Context, _ string) error {
			// the first wait is the seed load, the second the first form
			if waits.Add(1) >= 2 {
				cancel()
				return waitCtx.Err()
			}
			return nil
		},
	})
	err := runSeed(ctx, c, page, server.URL+"/")
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, int32(2), waits.Load(), "no form is tried after the crawl is cancelled")
}

// A submit that lands outside the scope is not explored, and the page it landed
// on is not recorded either: a vertex would put it in the paths export and in
// crawledOrigins, whose rewalk clears that origin's cookies and storage.
func TestEagerFormOutOfScopeDestinationIsNotRecorded(t *testing.T) {
	var landed atomic.Int32
	outside := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/landing":
			landed.Add(1)
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><a href="/elsewhere">elsewhere</a><script src="/app.js"></script></body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = fmt.Fprint(w, `[{path:"settings",component:Settings}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(outside.Close)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body>
			<form id="out" action="%s/landing" method="get">
				<input type="text" name="q">
				<button type="submit">Go</button>
			</form>
		</body></html>`, outside.URL)
	}))
	t.Cleanup(server.Close)

	// only the crawler judges the scope here, as it does for a page the
	// browser reached without a blocked document request
	c, page := newEagerFormCrawler(t, Options{
		ScopeValidator: func(u string) bool { return strings.HasPrefix(u, server.URL) },
	})

	require.NoError(t, runSeed(context.Background(), c, page, server.URL+"/"))
	require.Positive(t, landed.Load(), "the submit must reach the out-of-scope page")

	for _, u := range graphURLs(t, c) {
		require.Falsef(t, strings.HasPrefix(u, outside.URL), "out-of-scope destination %s must not be a graph vertex", u)
	}
	paths, _, err := c.crawlGraph.PathsFrom(emptyPageHash)
	require.NoError(t, err)
	for _, p := range paths {
		state, err := c.crawlGraph.GetPageState(p.TargetID)
		require.NoError(t, err)
		require.Falsef(t, strings.HasPrefix(state.URL, outside.URL), "out-of-scope destination %s must not be an exported path", state.URL)
	}
	seedURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	require.Equal(t, []string{seedURL.Scheme + "://" + seedURL.Host}, c.crawledOrigins())
	require.Empty(t, c.spaRoutes.drain(), "the destination's routes must not stay pending")
	for {
		nav, err := c.crawlQueue.Get()
		if err != nil {
			break
		}
		require.NotContains(t, nav.Input, outside.URL, "the destination's links are not queued")
		require.Truef(t, nav.Element == nil || !strings.Contains(nav.Element.Href, outside.URL),
			"out-of-scope destination %s must not be queued as a click", outside.URL)
	}
}
