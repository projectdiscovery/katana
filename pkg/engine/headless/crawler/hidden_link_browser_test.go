package crawler

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// A hidden link is followed by its live href, because that is what a click
// would load, while the destructive gate judges the element as collected. When
// the page rewrites the href in between, the gate has cleared one URL and the
// crawl loads another: the live target has to be judged as well.
func TestFollowHiddenLinkSkipsLiveDestructiveTarget(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var destructiveHits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/account/delete" {
			atomic.AddInt32(&destructiveHits, 1)
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<a id="hidden" href="/preview" style="display:none">Next</a>
		</body></html>`)
	}))
	defer server.Close()

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	defer l.Close()
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	defer l.PutBrowserToPool(page)
	require.NoError(t, page.Navigate(server.URL+"/page"))
	require.NoError(t, page.WaitLoad())

	live, err := page.Element("#hidden")
	require.NoError(t, err)

	// what the gate saw when the element was collected
	collected := &types.HTMLElement{TagName: "A", TextContent: "Next", Attributes: map[string]string{"href": "/preview"}}
	require.False(t, isDestructiveElement(collected), "the collected target is harmless")

	// the page rewrites the href after collection and before the follow
	_, err = live.Eval(`() => this.setAttribute("href", "/account/delete")`)
	require.NoError(t, err)

	c := &Crawler{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), options: Options{PageMaxTimeout: 10 * time.Second}}
	// a deliberate skip, not a failure: the crawl continues with the next action
	require.NoError(t, c.followHiddenLink(page, collected, live))
	time.Sleep(500 * time.Millisecond)

	require.Zero(t, atomic.LoadInt32(&destructiveHits), "the live target is destructive and must not be loaded")
}

// The live target is judged with the classifier the gate used for the link, not
// the stronger one the submit gate uses: a link under /payments/ that the gate
// cleared is still followed, or the guard would quietly narrow the crawl.
func TestFollowHiddenLinkFollowsLiveTargetTheGateWouldAccept(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var hits int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/payments/history" {
			atomic.AddInt32(&hits, 1)
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<a id="hidden" href="/preview" style="display:none">Next</a>
		</body></html>`)
	}))
	defer server.Close()

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	defer l.Close()
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	defer l.PutBrowserToPool(page)
	require.NoError(t, page.Navigate(server.URL+"/page"))
	require.NoError(t, page.WaitLoad())

	live, err := page.Element("#hidden")
	require.NoError(t, err)

	collected := &types.HTMLElement{TagName: "A", TextContent: "Next", Attributes: map[string]string{"href": "/preview"}}
	require.False(t, isDestructiveElement(collected), "the collected target is harmless")

	_, err = live.Eval(`() => this.setAttribute("href", "/payments/history")`)
	require.NoError(t, err)

	// the segment /payments/ is a payment word for a form target, not for a link
	require.True(t, isDestructiveTarget("/payments/history"))
	require.False(t, isDestructiveURL("/payments/history"))

	c := &Crawler{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), options: Options{PageMaxTimeout: 10 * time.Second}}
	require.NoError(t, c.followHiddenLink(page, collected, live))
	time.Sleep(500 * time.Millisecond)

	require.Equal(t, int32(1), atomic.LoadInt32(&hits), "the live target is one the gate accepts and must be loaded")
}
