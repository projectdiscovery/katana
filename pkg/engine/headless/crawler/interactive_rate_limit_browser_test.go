package crawler

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// -interactive reaches the site by clicking, not through the crawl queue, so
// the request limits have to see the root load and every click the explorer
// makes: a link is charged the host it requests, and a control that names no
// target is charged the page it is made on.
func TestInteractiveExplorerChargesItsRequests(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var mu sync.Mutex
	var hosts []string
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// the link leaves the page's host, so -hrl has to bucket it by its target
		link := strings.Replace(server.URL, "127.0.0.1", "localhost", 1) + "/next"
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>
			<a href="`+link+`">Next</a>
			<button>More</button>
		</body></html>`)
	}))
	defer server.Close()

	l, err := browser.NewLauncher(browser.LauncherOptions{MaxBrowsers: 1, NoSandbox: true})
	require.NoError(t, err)
	defer l.Close()

	c := &Crawler{
		logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		launcher: l,
		options: Options{
			PageMaxTimeout:       10 * time.Second,
			InteractionDepth:     2,
			InteractionMaxStates: 5,
			InteractionSelector:  "a, button",
			WaitRequest: func(_ context.Context, host string) error {
				mu.Lock()
				defer mu.Unlock()
				hosts = append(hosts, host)
				return nil
			},
		},
	}
	require.NoError(t, c.crawlInteractive(context.Background(), server.URL+"/page"))

	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, hosts, "localhost", "the link is charged the host it requests")
	require.GreaterOrEqual(t, countChargedHost(hosts, "127.0.0.1"), 2,
		"the root load and the click on a control that names no target are charged the page's host")
}

func countChargedHost(hosts []string, host string) int {
	total := 0
	for _, h := range hosts {
		if h == host {
			total++
		}
	}
	return total
}
