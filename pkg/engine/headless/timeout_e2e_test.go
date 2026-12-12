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

	"github.com/projectdiscovery/katana/pkg/engine/headless"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// -timeout bounds one page load in the headless engine. A page that never
// answers has to be abandoned after the timeout the user set, not after a fixed
// wait the engine chose.
func TestE2E_Crawl_RespectsTimeout(t *testing.T) {
	skipIfNoBrowser(t)

	var hits atomic.Int32
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-release:
		case <-time.After(10 * time.Second):
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>slow</body></html>`)
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	options, err := types.NewCrawlerOptions(&types.Options{
		Context:            ctx,
		MaxDepth:           1,
		Timeout:            1,
		BodyReadSize:       math.MaxInt,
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

	start := time.Now()
	crawlErr := engine.Crawl(server.URL + "/")
	elapsed := time.Since(start)
	if crawlErr != nil {
		require.True(t, errors.Is(crawlErr, context.DeadlineExceeded), "unexpected crawl error: %v", crawlErr)
	}
	require.GreaterOrEqual(t, hits.Load(), int32(1), "the delayed handler must have been hit")
	require.Less(t, elapsed, 6*time.Second, "the crawl waited %s for a page -timeout 1 should have abandoned", elapsed)
}
