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

// dialogPage opens a welcome dialog over the page until it is dismissed, as
// many apps do on a first visit. aria-modal is false, as Angular Material
// renders it. Its overlay covers every button behind it,
// and the dialog comes last in the document, so a crawl that clicks in
// document order meets a dozen covered buttons before the one that closes it.
const dialogPage = `<!doctype html><html><head><title>app</title><style>
#overlay{position:fixed;inset:0;background:rgba(0,0,0,.5);z-index:10}
#dialog{position:fixed;top:30%%;left:30%%;background:#fff;padding:20px;z-index:11}
</style></head><body>
%s
<div id="overlay"></div>
<div id="dialog" role="dialog" aria-modal="false"><p>Welcome</p><button id="dismiss">Dismiss</button></div>
<script>
function closeDialog() { document.getElementById("overlay").remove(); document.getElementById("dialog").remove(); }
document.getElementById("dismiss").addEventListener("click", function () { document.cookie = "welcome=dismissed; path=/"; closeDialog(); });
if (document.cookie.includes("welcome=dismissed")) closeDialog();
document.querySelectorAll("button[data-api]").forEach(function (b) { b.addEventListener("click", function () { fetch("/api/" + b.dataset.api); }); });
</script></body></html>`

func TestE2E_Crawl_DismissesDialogBeforeClickingBehindIt(t *testing.T) {
	skipIfNoBrowser(t)

	var buttons strings.Builder
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&buttons, `<button id="b%d" data-api="b%d">Action %d</button>`, i, i, i)
	}
	var mu sync.Mutex
	hits := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = fmt.Fprintf(w, dialogPage, buttons.String())
		}
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	c, err := crawler.New(crawler.Options{
		Context:          ctx,
		MaxBrowsers:      1,
		MaxDepth:         2,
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
	clicked := 0
	for i := 1; i <= 12; i++ {
		if hits[fmt.Sprintf("/api/b%d", i)] > 0 {
			clicked++
		}
	}
	require.Equal(t, 12, clicked, "every button behind the dialog is clicked once it is dismissed, hits=%v", hits)
}

// hiddenDrawerPage keeps a closed drawer in the DOM with visibility: hidden, as
// many component libraries do. It still has layout boxes, but nothing in it can
// be clicked, so its buttons must not be tried before the page's own.
const hiddenDrawerPage = `<!doctype html><html><head><title>app</title></head><body>
%s
<div role="dialog" aria-modal="true" style="visibility:hidden">%s</div>
<script>
document.querySelectorAll("button[data-api]").forEach(function (b) { b.addEventListener("click", function () { fetch("/api/" + b.dataset.api); }); });
</script></body></html>`

func TestE2E_Crawl_IgnoresDialogHiddenWithVisibility(t *testing.T) {
	skipIfNoBrowser(t)

	var buttons, drawer strings.Builder
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&buttons, `<button id="b%d" data-api="b%d">Action %d</button>`, i, i, i)
		fmt.Fprintf(&drawer, `<button id="d%d">Drawer %d</button>`, i, i)
	}
	var mu sync.Mutex
	hits := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = fmt.Fprintf(w, hiddenDrawerPage, buttons.String(), drawer.String())
		}
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	c, err := crawler.New(crawler.Options{
		Context:          ctx,
		MaxBrowsers:      1,
		MaxDepth:         2,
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
	clicked := 0
	for i := 1; i <= 12; i++ {
		if hits[fmt.Sprintf("/api/b%d", i)] > 0 {
			clicked++
		}
	}
	require.Equal(t, 12, clicked, "the page's buttons are clicked before the hidden drawer's, hits=%v", hits)
}

// collapsedDrawerPage is hiddenDrawerPage with visibility: collapse, which
// keeps its layout boxes while painting nothing on a block element.
const collapsedDrawerPage = `<!doctype html><html><head><title>app</title></head><body>
%s
<div role="dialog" aria-modal="true" style="visibility:collapse">%s</div>
<script>
document.querySelectorAll("button[data-api]").forEach(function (b) { b.addEventListener("click", function () { fetch("/api/" + b.dataset.api); }); });
</script></body></html>`

func TestE2E_Crawl_IgnoresDialogHiddenWithVisibilityCollapse(t *testing.T) {
	skipIfNoBrowser(t)

	var buttons, drawer strings.Builder
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&buttons, `<button id="b%d" data-api="b%d">Action %d</button>`, i, i, i)
		fmt.Fprintf(&drawer, `<button id="d%d">Drawer %d</button>`, i, i)
	}
	var mu sync.Mutex
	hits := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = fmt.Fprintf(w, collapsedDrawerPage, buttons.String(), drawer.String())
		}
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	c, err := crawler.New(crawler.Options{
		Context:          ctx,
		MaxBrowsers:      1,
		MaxDepth:         2,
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
	clicked := 0
	for i := 1; i <= 12; i++ {
		if hits[fmt.Sprintf("/api/b%d", i)] > 0 {
			clicked++
		}
	}
	require.Equal(t, 12, clicked, "the page's buttons are clicked before the collapsed drawer's, hits=%v", hits)
}

// hiddenPanelPage has a visible dialog holding an inactive display:none panel
// with buttons of its own. Those buttons cannot be clicked, so they must not be
// promoted ahead of the page's working buttons.
const hiddenPanelPage = `<!doctype html><html><head><title>app</title><style>
#panel{display:none}
#dialog{position:static}
</style></head><body>
%s
<div id="dialog" role="dialog"><div id="panel">%s</div></div>
<script>
document.querySelectorAll("button[data-api]").forEach(function (b) { b.addEventListener("click", function () { fetch("/api/" + b.dataset.api); }); });
</script></body></html>`

func TestE2E_Crawl_IgnoresHiddenPanelInsideDialog(t *testing.T) {
	skipIfNoBrowser(t)

	var buttons, panel strings.Builder
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&buttons, `<button id="b%d" data-api="b%d">Action %d</button>`, i, i, i)
		fmt.Fprintf(&panel, `<button id="p%d">Panel %d</button>`, i, i)
	}
	var mu sync.Mutex
	hits := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = fmt.Fprintf(w, hiddenPanelPage, buttons.String(), panel.String())
		}
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	c, err := crawler.New(crawler.Options{
		Context:          ctx,
		MaxBrowsers:      1,
		MaxDepth:         2,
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
	clicked := 0
	for i := 1; i <= 12; i++ {
		if hits[fmt.Sprintf("/api/b%d", i)] > 0 {
			clicked++
		}
	}
	require.Equal(t, 12, clicked, "the page's buttons are clicked before the hidden panel's, hits=%v", hits)
}

// contentsLinkPage has an open dialog whose control is an anchor with
// display:contents, so the anchor has no box of its own while its span renders.
// The link must be moved ahead of the covered page buttons. A second
// display:contents link sits in a display:none panel and has no rendered
// content, so it must stay behind them.
const contentsLinkPage = `<!doctype html><html><head><title>app</title><style>
#overlay{position:fixed;inset:0;background:rgba(0,0,0,.5);z-index:10}
#dialog{position:fixed;top:30%%;left:30%%;background:#fff;padding:20px;z-index:11}
#panel{display:none}
</style></head><body>
%s
<div id="overlay"></div>
<div id="dialog" role="dialog"><div id="panel"><a href="/hidden" style="display:contents"><span>Hidden</span></a></div><a href="/after" style="display:contents"><span>Continue</span></a></div>
<script>
document.querySelectorAll("button[data-api]").forEach(function (b) { b.addEventListener("click", function () { fetch("/api/" + b.dataset.api); }); });
</script></body></html>`

func TestE2E_Crawl_PromotesDisplayContentsLinkInDialog(t *testing.T) {
	skipIfNoBrowser(t)

	var buttons strings.Builder
	for i := 1; i <= 12; i++ {
		fmt.Fprintf(&buttons, `<button id="b%d" data-api="b%d">Action %d</button>`, i, i, i)
	}
	var mu sync.Mutex
	hits := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = fmt.Fprintf(w, contentsLinkPage, buttons.String())
			return
		}
		_, _ = fmt.Fprint(w, "<!doctype html><title>done</title>")
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	c, err := crawler.New(crawler.Options{
		Context:          ctx,
		MaxBrowsers:      1,
		MaxDepth:         2,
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
	require.Greater(t, hits["/after"], 0, "the rendered display:contents link in the dialog is followed before the covered buttons, hits=%v", hits)
	require.Zero(t, hits["/hidden"], "the display:contents link in the hidden panel is not promoted, hits=%v", hits)
}
