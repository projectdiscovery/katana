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

// A page assembled from components keeps its form inside an open shadow root,
// where a document query never finds it. The crawl read forms from the
// document only, so such a page offered no form to fill and the request the
// component's form makes was never sent.
func TestFormInsideAShadowRootIsSubmitted(t *testing.T) {
	site := newFillSite(t, `
		<div id="host"></div>
		<script>
			const root = document.getElementById('host').attachShadow({mode: 'open'});
			root.innerHTML = '<form id="f" action="/submit" method="post">' +
				'<input type="text" name="city">' +
				'<button type="submit">Go</button></form>';
		</script>`)
	page := fillPage(t, site)
	c := fillCrawler()

	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)

	values, _ := site.submitted()
	require.NotEmpty(t, values.Get("city"), "the field inside the shadow root is filled")
}

// The interactive explorer clicks the controls a page offers. A control inside
// an open shadow root has no XPath from the document, so it was collected
// without one and the click never reached it.
func TestInteractiveControlInsideAShadowRootIsClicked(t *testing.T) {
	chromium := chromiumForTests(t)

	const seedPage = `<!doctype html><html><body>
		<div id="host"></div>
		<script>
			const root = document.getElementById('host').attachShadow({mode: 'open'});
			root.innerHTML = '<button id="go">Open</button>';
			root.getElementById('go').addEventListener('click', () => location.assign('/hit'));
		</script>
	</body></html>`

	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, seedPage)
		case "/hit":
			hits.Add(1)
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, "<!doctype html><html><body><p>clicked</p></body></html>")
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
			PageMaxTimeout:      10 * time.Second,
			ScopeValidator:      allow,
			InteractionSelector: "a, button, input",
		},
	}

	ctx := context.Background()
	require.NoError(t, page.Navigate(server.URL+"/"))
	require.NoError(t, page.WaitLoad())

	e := &interactiveExplorer{crawler: c, page: page, ctx: ctx}
	items, err := e.candidates(server.URL + "/")
	require.NoError(t, err)

	var control *types.HTMLElement
	for _, item := range items {
		if item.ID == "go" {
			control = item
			break
		}
	}
	require.NotNil(t, control, "the control inside the shadow root must be a click candidate, got %d candidates", len(items))
	require.NoError(t, e.click(control))
	require.Eventually(t, func() bool { return hits.Load() == 1 }, 5*time.Second, 100*time.Millisecond,
		"the click on the control inside the shadow root must reach the page it opens")
}
