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

	"github.com/projectdiscovery/katana/pkg/engine/headless"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// -retry is the crawl's retry budget for a request that fails at the transport
// level. The headless engine never read it, so a connection reset on the seed
// ended the crawl where the standard engine would have tried again.
func TestE2E_Crawl_RetriesAFailedNavigation(t *testing.T) {
	skipIfNoBrowser(t)

	var attempts int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&attempts, 1) == 1 {
			// drop the first connection without answering, the way a reset
			// does, so the browser reports a failed navigation
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.(*net.TCPConn).SetLinger(0)
					_ = conn.Close()
					return
				}
			}
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body>ok</body></html>`)
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	options, err := types.NewCrawlerOptions(&types.Options{
		Context:           ctx,
		MaxDepth:          1,
		Timeout:           10,
		Retries:           1,
		BodyReadSize:      math.MaxInt,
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
	require.GreaterOrEqual(t, atomic.LoadInt32(&attempts), int32(2),
		"the seed was attempted %d time(s); -retry 1 should have tried again", attempts)
}
