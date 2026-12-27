package headless_test

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/internal/testutils/browserlimit"
	"github.com/projectdiscovery/katana/pkg/engine/headless"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// The redirect's destination refuses the first navigation. Unlike a dropped
// connection, Chrome does not retry this GET itself, so this fails on dev and
// succeeds only when the crawler retries the queued page load.
func TestE2E_Crawl_RetriesAFailedNavigation(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)
	wsURL := sharedBrowserWSURL(t)

	deadListener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	deadURL := "http://" + deadListener.Addr().String() + "/unreachable"

	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			http.Redirect(w, r, deadURL, http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>ok</body></html>`)
	}))
	t.Cleanup(server.Close)
	require.NoError(t, deadListener.Close())

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	options, err := types.NewCrawlerOptions(&types.Options{
		Context:           ctx,
		MaxDepth:          1,
		Timeout:           10,
		Retries:           1,
		BodyReadSize:      math.MaxInt,
		ChromeWSUrl:       wsURL,
		Headless:          true,
		HeadlessNoSandbox: true,
		FieldScope:        "rdn",
		Silent:            true,
		Concurrency:       1,
		Parallelism:       1,
		PageLoadStrategy:  "load",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	engine, err := headless.New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = engine.Close() })

	_ = engine.Crawl(server.URL + "/")
	require.GreaterOrEqual(t, attempts.Load(), int32(2),
		"the seed was requested %d time(s); -retry 1 should have retried the failed redirect navigation", attempts.Load())
}
