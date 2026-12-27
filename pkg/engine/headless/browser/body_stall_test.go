package browser

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/stretchr/testify/require"
)

// A response whose body never ends must not hold up the paused requests that
// follow it, the next navigation included.
func TestNeverEndingBodyDoesNotStallNextNavigation(t *testing.T) {
	skipIfNoBrowser(t)

	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/hang" {
			_, _ = fmt.Fprint(w, "<html><body>start")
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		_, _ = fmt.Fprint(w, "<html><body>ok</body></html>")
	}))
	defer server.Close()
	defer close(release)

	var mu sync.Mutex
	var seen []string
	launcher, err := NewLauncher(LauncherOptions{
		MaxBrowsers: 1,
		NoSandbox:   true,
		TrafficCallback: func(r *output.Result) {
			mu.Lock()
			seen = append(seen, r.Request.URL)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	defer launcher.Close()

	page, err := launcher.GetPageFromPool()
	require.NoError(t, err)
	defer launcher.PutBrowserToPool(page)

	go func() { _ = page.Navigate(server.URL + "/hang") }()
	time.Sleep(500 * time.Millisecond)

	start := time.Now()
	require.NoError(t, page.Timeout(8*time.Second).Navigate(server.URL+"/ok"))
	require.NoError(t, page.Timeout(8*time.Second).WaitLoad())
	require.Less(t, time.Since(start), 8*time.Second)

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, u := range seen {
			if u == server.URL+"/ok" {
				return true
			}
		}
		return false
	}, 5*time.Second, 50*time.Millisecond, "the finite response must still be captured")
}

// A page that stops answering script evaluation must not hang the heuristic
// wait: every Eval it makes is bounded by the page timeout.
func TestWaitPageLoadHeuristicsBoundedWhenPageStopsAnswering(t *testing.T) {
	skipIfNoBrowser(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, "<html><body>ok</body></html>")
	}))
	defer server.Close()

	launcher, err := NewLauncher(LauncherOptions{
		MaxBrowsers:      1,
		NoSandbox:        true,
		PageLoadStrategy: "heuristic",
		PageMaxTimeout:   2 * time.Second,
	})
	require.NoError(t, err)
	defer launcher.Close()

	page, err := launcher.GetPageFromPool()
	require.NoError(t, err)
	defer launcher.PutBrowserToPool(page)
	require.NoError(t, page.Navigate(server.URL))
	require.NoError(t, page.WaitLoad())

	go func() { _, _ = page.Eval("() => { for (;;) {} }") }()
	time.Sleep(300 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		_ = page.WaitPageLoadHeurisitics()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("WaitPageLoadHeurisitics did not return within its limit")
	}
}
