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

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	options, err := types.NewCrawlerOptions(&types.Options{
		Context:  ctx,
		MaxDepth: 1,
		// the page timeout also covers the first navigation of a cold browser,
		// so it has to leave room for that navigation to reach the server at all
		Timeout:           30,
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

	crawlDone := make(chan error, 1)
	go func() { crawlDone <- engine.Crawl(server.URL + "/") }()

	// wait for the seed request instead of assuming a cold browser sends it
	// inside a fixed window, and stop early when the crawl returns: a crawl
	// that failed before navigating has to report its own error instead of
	// reading as a request that never arrived
	var crawlErr error
	crawlReturned := false
	deadline := time.After(60 * time.Second)
	for !crawlReturned && attempts.Load() < 1 {
		select {
		case crawlErr = <-crawlDone:
			crawlReturned = true
		case <-deadline:
			t.Fatal("the seed was never requested within 60s")
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !crawlReturned {
		select {
		case crawlErr = <-crawlDone:
		case <-time.After(90 * time.Second):
			t.Fatal("the crawl did not return")
		}
	}

	// a crawl that ended before it requested the seed says so, rather than reading
	// as a retry that did not happen: a first navigation cut by the page timeout is
	// not retried, so the retry assertion has nothing to say about it
	if attempts.Load() == 0 {
		t.Fatalf("the crawl returned without requesting the seed (crawl error: %v)", crawlErr)
	}

	require.GreaterOrEqual(t, attempts.Load(), int32(2),
		"the seed was requested %d time(s); -retry 1 should have retried the failed redirect navigation (crawl error: %v)", attempts.Load(), crawlErr)
}
