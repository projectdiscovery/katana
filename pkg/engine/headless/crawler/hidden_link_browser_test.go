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
	_ = c.followHiddenLink(page, collected, live)
	time.Sleep(500 * time.Millisecond)

	require.Zero(t, atomic.LoadInt32(&destructiveHits), "the live target is destructive and must not be loaded")
}
