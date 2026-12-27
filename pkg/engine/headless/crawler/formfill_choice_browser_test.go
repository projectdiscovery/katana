package crawler

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// fillSite serves a page with a form and records what the form submitted.
type fillSite struct {
	srv    *httptest.Server
	mu     sync.Mutex
	values url.Values
	path   string
	hits   int
}

func newFillSite(t *testing.T, formHTML string) *fillSite {
	t.Helper()
	site := &fillSite{}
	site.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = r.ParseForm()
			site.mu.Lock()
			site.values = r.PostForm
			site.path = r.URL.Path
			site.hits++
			site.mu.Unlock()
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, "<!doctype html><html><body><h1>done</h1></body></html>")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<!doctype html><html><body>"+formHTML+"</body></html>")
	}))
	t.Cleanup(site.srv.Close)
	return site
}

func (s *fillSite) submittedPath() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.path
}

func (s *fillSite) submitted() (url.Values, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values, s.hits
}

func fillPage(t *testing.T, site *fillSite) *browser.BrowserPage {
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
	require.NoError(t, page.Navigate(site.srv.URL+"/form"))
	require.NoError(t, page.WaitLoad())
	return page
}

func fillCrawler() *Crawler {
	return &Crawler{
		logger: slog.Default(),
		options: Options{
			AutomaticFormFill: true,
			PageMaxTimeout:    10 * time.Second,
		},
	}
}

// Control: a form of plain text inputs is filled and submitted, so the
// harness itself is sound.
func TestFormFillSubmitsPlainTextInputs(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input type="text" name="city">
			<button type="submit">Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)
	values, _ := site.submitted()
	require.NotEmpty(t, values.Get("city"), "the text input is filled")
}

// A radio group with value attributes, a checkbox with a value attribute and
// an input without a type attribute are the ordinary way a form is written.
func TestFormFillChecksChoiceInputs(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input name="q">
			<input type="radio" name="plan" value="basic">
			<input type="radio" name="plan" value="pro">
			<input type="checkbox" name="terms" value="yes">
			<button type="submit">Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)
	values, _ := site.submitted()
	t.Logf("submitted: %v", values)
	require.NotEmpty(t, values.Get("q"), "an input without a type attribute is a text input")
	// which option a radio group suggests is the fill pass's business; what
	// this checks is that one of the group is actually selected
	require.Contains(t, []string{"basic", "pro"}, values.Get("plan"), "one option of the radio group is selected")
	require.Equal(t, "yes", values.Get("terms"), "the checkbox is checked")
}
