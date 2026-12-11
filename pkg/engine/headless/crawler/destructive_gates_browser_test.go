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
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// gateSite is served at /account/delete. It has a form whose benign action is
// overridden by a relative formaction that only resolves to the destructive
// page in the browser, a form posting to the destructive target whose hidden
// input named "action" shadows form.action, and a benign form as a control.
// It counts the posts each path receives.
type gateSite struct {
	srv  *httptest.Server
	mu   sync.Mutex
	hits map[string]int
}

func newGateSite(t *testing.T) *gateSite {
	t.Helper()
	site := &gateSite{hits: map[string]int{}}
	site.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			site.mu.Lock()
			site.hits[r.URL.Path]++
			site.mu.Unlock()
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form id="relative" action="/profile" method="post">
				<input type="text" name="q">
				<button id="relative-submit" type="submit" formaction="?confirm=1">Continue</button>
			</form>
			<form id="shadowed" action="/account/delete" method="post">
				<input type="hidden" name="action" value="x">
				<input type="text" name="q">
				<button id="shadowed-submit" type="submit">Continue</button>
			</form>
			<form id="benign" action="/profile" method="post">
				<input type="text" name="q">
				<button id="benign-submit" type="submit">Continue</button>
			</form>
		</body></html>`)
	}))
	t.Cleanup(site.srv.Close)
	return site
}

func (s *gateSite) posts(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[path]
}

func gatePage(t *testing.T, site *gateSite) *browser.BrowserPage {
	t.Helper()
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	t.Cleanup(func() { l.PutBrowserToPool(page) })
	require.NoError(t, page.Navigate(site.srv.URL+"/account/delete"))
	require.NoError(t, page.WaitLoad())
	return page
}

func gateCrawler(allowDestructive bool) *Crawler {
	return &Crawler{
		logger: slog.Default(),
		options: Options{
			AutomaticFormFill:       true,
			AllowDestructiveActions: allowDestructive,
			PageMaxTimeout:          10 * time.Second,
		},
	}
}

func formByID(t *testing.T, page *browser.BrowserPage, id string) *types.HTMLForm {
	t.Helper()
	forms, err := page.GetAllForms()
	require.NoError(t, err)
	for _, f := range forms {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("form %q not collected", id)
	return nil
}

func TestFormFillSkipsDestructiveSubmitTarget(t *testing.T) {
	site := newGateSite(t)
	page := gatePage(t, site)
	c := gateCrawler(false)

	// the collected form does not reveal the target: only the live submit
	// target of the browser can stop it
	relative := formByID(t, page, "relative")
	require.False(t, isDestructiveForm(relative, nil), "the collected action is /profile")
	require.NoError(t, c.processForm(context.Background(), page, relative))
	time.Sleep(1500 * time.Millisecond)
	require.Zero(t, site.posts("/account/delete"), "the form must not be submitted to the destructive page")
	require.Zero(t, site.posts("/profile"))

	// a form whose action input shadows form.action is skipped too
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "shadowed")))
	time.Sleep(1500 * time.Millisecond)
	require.Zero(t, site.posts("/account/delete"), "the shadowed destructive form must not be submitted")

	// a benign form is still filled and submitted
	require.NoError(t, page.Navigate(site.srv.URL+"/account/delete"))
	require.NoError(t, page.WaitLoad())
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "benign")))
	require.Eventually(t, func() bool { return site.posts("/profile") == 1 }, 5*time.Second, 100*time.Millisecond)
}

func TestInteractiveExplorerJudgesShadowedSubmitTarget(t *testing.T) {
	site := newGateSite(t)
	page := gatePage(t, site)

	shadowed, err := page.GetElementFromXpath(`//*[@id="shadowed-submit"]`)
	require.NoError(t, err)
	benign, err := page.GetElementFromXpath(`//*[@id="benign-submit"]`)
	require.NoError(t, err)

	relative, err := page.GetElementFromXpath(`//*[@id="relative-submit"]`)
	require.NoError(t, err)

	e := &interactiveExplorer{crawler: gateCrawler(false), page: page, ctx: context.Background()}
	require.True(t, e.destructive(shadowed), "the submit target is destructive")
	require.True(t, e.destructive(relative), "a relative formaction resolves to the destructive page")
	require.False(t, e.destructive(benign))

	e.crawler = gateCrawler(true)
	require.False(t, e.destructive(shadowed), "the gate is off with AllowDestructiveActions")
}

func TestCrawlClickSkipsShadowedDestructiveSubmit(t *testing.T) {
	site := newGateSite(t)
	page := gatePage(t, site)
	c := gateCrawler(false)

	shadowed, err := page.GetElementFromXpath(`//*[@id="shadowed-submit"]`)
	require.NoError(t, err)
	action := &types.Action{Type: types.ActionTypeLeftClick, Element: shadowed}
	require.NoError(t, c.dispatchCrawlAction(context.Background(), action, page, true))
	time.Sleep(1500 * time.Millisecond)
	require.Zero(t, site.posts("/account/delete"), "the click on a destructive submit must be skipped")

	relative, err := page.GetElementFromXpath(`//*[@id="relative-submit"]`)
	require.NoError(t, err)
	require.NoError(t, c.dispatchCrawlAction(context.Background(), &types.Action{Type: types.ActionTypeLeftClick, Element: relative}, page, true))
	time.Sleep(1500 * time.Millisecond)
	require.Zero(t, site.posts("/account/delete"), "a relative formaction onto the destructive page must be skipped")
}
