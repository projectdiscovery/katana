package headless_test

import (
	"context"
	"errors"
	"fmt"
	"math"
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

// -timeout bounds one page load in the headless engine. A page that never
// answers has to be abandoned after the timeout the user set, not after a fixed
// wait the engine chose.
func TestE2E_Crawl_RespectsTimeout(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserlimit.Acquire(t)
	wsURL := sharedBrowserWSURL(t)

	// the wait is timed from the first request, not from the crawl start:
	// launching the browser can take seconds on a slow runner, and -timeout
	// does not bound it
	var hits atomic.Int32
	var firstHit atomic.Int64
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstHit.CompareAndSwap(0, time.Now().UnixNano())
		hits.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>slow</body></html>`)
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	options, err := types.NewCrawlerOptions(&types.Options{
		Context:  ctx,
		MaxDepth: 1,
		// long enough for a cold browser to send the request before it runs out
		Timeout:            3,
		BodyReadSize:       math.MaxInt,
		ChromeWSUrl:        wsURL,
		UseInstalledChrome: true,
		HeadlessNoSandbox:  true,
		Headless:           true,
		FieldScope:         "rdn",
		Silent:             true,
		Concurrency:        1,
		Parallelism:        1,
		PageLoadStrategy:   "load",
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	engine, err := headless.New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = engine.Close() })

	crawlErr := engine.Crawl(server.URL + "/")
	done := time.Now()
	if crawlErr != nil {
		require.True(t, errors.Is(crawlErr, context.DeadlineExceeded), "unexpected crawl error: %v", crawlErr)
	}
	require.GreaterOrEqual(t, hits.Load(), int32(1), "the delayed handler must have been hit")
	waited := done.Sub(time.Unix(0, firstHit.Load()))
	require.Less(t, waited, 15*time.Second, "the crawl waited %s for a page -timeout 3 should have abandoned", waited)
}
