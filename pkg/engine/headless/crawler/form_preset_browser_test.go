package crawler

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// A field that already holds a value is submitted with that value, not with
// the value typed after it.
func TestFormFillKeepsPresetValuesOnce(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	posted := make(chan url.Values, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			posted <- r.PostForm
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><form id="f" action="/f" method="post">
			<input type="text" name="city" value="Paris">
			<input type="search" name="q" value="shoes">
			<textarea name="note">hello</textarea>
			<button type="submit">Go</button>
		</form></body></html>`)
	}))
	t.Cleanup(srv.Close)

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	t.Cleanup(l.Close)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	t.Cleanup(func() { l.PutBrowserToPool(page) })
	loading := page.Timeout(20 * time.Second)
	require.NoError(t, loading.Navigate(srv.URL+"/"))
	require.NoError(t, loading.WaitLoad())
	require.NoError(t, gateCrawler(false).processForm(context.Background(), page, formByID(t, page, "f")))

	select {
	case values := <-posted:
		require.Equal(t, "Paris", values.Get("city"))
		require.Equal(t, "shoes", values.Get("q"))
		// a textarea gets the placeholder value, which replaces the preset text
		require.Equal(t, utils.FormData.Placeholder, values.Get("note"))
	case <-time.After(30 * time.Second):
		t.Fatal("the form was not submitted")
	}
}
