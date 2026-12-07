package crawler

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// The submit target is what the browser resolves: a relative formaction on a
// destructive page, or the action of the form of a neutral button.
func TestIsDestructiveSubmitTarget(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<form action="/account/delete" method="post">
				<button id="relative" formaction="?confirm=1">Continue</button>
				<button id="neutral">Continue</button>
				<button id="preview" formaction="/preview">Continue</button>
				<button id="plain" type="button">Continue</button>
				<button id="reset" type="reset">Continue</button>
				<input id="image" type="image" src="x.png" alt="Go" formaction="?confirm=1">
			</form>
			<form action="/payments/purchase" method="post"><button id="purchase">Continue</button></form>
			<form action="/account/delete" method="post"><input type="hidden" name="action" value="x"><button id="shadowed">Continue</button></form>
			<form action="/profile" method="post"><button id="save">Continue</button></form>
			<button id="loose">Continue</button>
		</body></html>`)
	}))
	defer server.Close()

	launcher, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	defer launcher.Close()
	page, err := launcher.GetPageFromPool()
	require.NoError(t, err)
	defer launcher.PutBrowserToPool(page)
	// the page itself is /account/delete: the relative formaction resolves
	// against it
	require.NoError(t, page.Navigate(server.URL+"/account/delete"))
	require.NoError(t, page.WaitLoad())

	tests := map[string]bool{
		"relative": true, "neutral": true, "purchase": true, "shadowed": true,
		"preview": false, "save": false, "loose": false,
		// a button that does not submit posts nothing
		"plain": false, "reset": false, "image": true,
	}
	for id, want := range tests {
		el, err := page.Element("#" + id)
		require.NoError(t, err, id)
		require.Equal(t, want, isDestructiveSubmitTarget(el), id)
	}

	// a page handler can move the target after the first judgement, so the
	// helper reads the live control each time
	el, err := page.Element("#save")
	require.NoError(t, err)
	require.False(t, isDestructiveSubmitTarget(el))
	_, err = el.Eval(`() => this.setAttribute("formaction", "/account/delete")`)
	require.NoError(t, err)
	require.True(t, isDestructiveSubmitTarget(el), "target changed after the first check")

	// a control that is gone cannot be judged: the gate stays closed
	el, err = page.Element("#save")
	require.NoError(t, err)
	require.NoError(t, page.Navigate(server.URL+"/other"))
	require.NoError(t, page.WaitLoad())
	require.True(t, isDestructiveSubmitTarget(el), "detached control")
}
