package browser

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestUnsettledPageTakesTheFallbackWait covers a page that never goes quiet:
// its DOM keeps changing past the URL poll, so the settle wait has to report
// that, and the heuristic branch has to run the fallback windows instead of
// returning on a page that merely finished loading.
func TestUnsettledPageTakesTheFallbackWait(t *testing.T) {
	skipIfNoBrowser(t)

	// The windows are scaled down so the two paths separate by far more than
	// the jitter of a CI runner: the early return ends just after the poll,
	// while the fallback spends the idle window and a second stability window
	// on top of it.
	orig := defaultWaitOptions
	defaultWaitOptions = WaitOptions{
		URLPollInterval: 20 * time.Millisecond,
		URLPollTimeout:  300 * time.Millisecond,
		PostChangeWait:  50 * time.Millisecond,
		IdleWait:        400 * time.Millisecond,
		DOMStableWait:   200 * time.Millisecond,
		MaxTimeout:      5 * time.Second,
	}
	t.Cleanup(func() { defaultWaitOptions = orig })

	const noisyPage = `<!doctype html><html><body><div id="log"></div>
		<script>
			window.mutations = 0;
			setInterval(() => {
				const el = document.createElement('span');
				el.textContent = String(window.mutations++);
				document.getElementById('log').appendChild(el);
			}, 20);
		</script></body></html>`
	const quietPage = `<!doctype html><html><body><p>still</p></body></html>`

	mux := http.NewServeMux()
	mux.HandleFunc("/noisy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, noisyPage)
	})
	mux.HandleFunc("/quiet", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, quietPage)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	l, err := NewLauncher(LauncherOptions{MaxBrowsers: 1, NoSandbox: true, PageLoadStrategy: "heuristic"})
	require.NoError(t, err)
	t.Cleanup(l.Close)

	// a page that goes quiet settles on the poll's own watch and returns
	// without the fallback windows
	quiet, err := l.GetPageFromPool()
	require.NoError(t, err)
	require.NoError(t, quiet.Navigate(server.URL+"/quiet"))
	require.NoError(t, quiet.WaitLoad())
	start := time.Now()
	require.NoError(t, quiet.WaitPageLoadHeurisitics())
	quietElapsed := time.Since(start)
	l.PutBrowserToPool(quiet)

	// a page that keeps changing never settles, so the wait has to say so
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	require.NoError(t, page.Navigate(server.URL+"/noisy"))
	require.NoError(t, page.WaitLoad())
	start = time.Now()
	require.NoError(t, page.WaitPageLoadHeurisitics())
	elapsed := time.Since(start)

	mutations, err := page.Eval(`() => window.mutations`)
	require.NoError(t, err)
	l.PutBrowserToPool(page)

	require.Greater(t, int(mutations.Value.Int()), 10, "the page kept changing through the wait")
	require.GreaterOrEqual(t, elapsed, defaultWaitOptions.URLPollTimeout+defaultWaitOptions.IdleWait,
		"a page that never settled must take the fallback wait, not the early return (took %s, quiet page took %s)", elapsed, quietElapsed)
	require.Less(t, quietElapsed, defaultWaitOptions.URLPollTimeout+defaultWaitOptions.IdleWait,
		"a page that settled on the poll's watch must not pay the fallback windows (took %s)", quietElapsed)
}
