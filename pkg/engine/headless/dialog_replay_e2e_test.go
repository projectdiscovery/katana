package headless_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler"
	"github.com/stretchr/testify/require"
)

// dismissedForGoodPage shows a welcome dialog until a cookie says it was
// dismissed, and each button on the page leaves for another page. The buttons
// were recorded on the page with the dialog open, which the site never serves
// again once the cookie is set, so going back to click the next one has to
// accept the page without the dialog.
const dismissedForGoodPage = `<!doctype html><html><head><title>app</title></head><body>
<div id="dialog" role="dialog"><p>Welcome</p><button id="dismiss">Dismiss</button></div>
%s
<script>
document.getElementById("dismiss").addEventListener("click", function () { document.cookie = "welcome=dismissed; path=/"; document.getElementById("dialog").remove(); });
if (document.cookie.includes("welcome=dismissed")) document.getElementById("dialog").remove();
document.querySelectorAll("button[data-page]").forEach(function (b) { b.addEventListener("click", function () { location.href = "/page/" + b.dataset.page; }); });
</script></body></html>`

func TestE2E_Crawl_ReturnsToPageAfterDialogIsGone(t *testing.T) {
	skipIfNoBrowser(t)

	var buttons strings.Builder
	for i := 1; i <= 6; i++ {
		fmt.Fprintf(&buttons, `<button id="b%d" data-page="p%d">Open %d</button>`, i, i, i)
	}
	var mu sync.Mutex
	hits := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = fmt.Fprintf(w, dismissedForGoodPage, buttons.String())
			return
		}
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>page</body></html>`)
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	c, err := crawler.New(crawler.Options{
		Context:          ctx,
		MaxBrowsers:      1,
		MaxDepth:         3,
		MaxFailureCount:  10,
		MaxCrawlDuration: 3 * time.Minute,
		PageMaxTimeout:   15 * time.Second,
		NoSandbox:        true,
		Logger:           slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		ScopeValidator:   func(u string) bool { return strings.HasPrefix(u, server.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)
	require.NoError(t, c.Crawl(server.URL+"/"))

	mu.Lock()
	defer mu.Unlock()
	opened := 0
	for i := 1; i <= 6; i++ {
		if hits[fmt.Sprintf("/page/p%d", i)] > 0 {
			opened++
		}
	}
	require.Equal(t, 6, opened, "every button recorded with the dialog open is clicked, hits=%v", hits)
}
