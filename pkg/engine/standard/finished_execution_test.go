package standard

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

func newDelayedCheckpointCrawler(t *testing.T, ctx context.Context, delay int, onResult func(output.Result)) *Crawler {
	t.Helper()
	options, err := types.NewCrawlerOptions(&types.Options{
		Context:      ctx,
		MaxDepth:     chainLength + 2,
		FieldScope:   "rdn",
		BodyReadSize: math.MaxInt,
		Timeout:      5,
		Retries:      1,
		Concurrency:  1,
		Parallelism:  1,
		RateLimit:    150,
		Delay:        delay,
		Strategy:     "depth-first",
		Silent:       true,
		OnResult:     onResult,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	return crawler
}

// A request that was handed to a worker and dropped before it was made is not
// finished. Here the run is cancelled while the child waits out the delay, so
// the worker returns without requesting it. Reporting that child as finished
// would make a resumed run reject a URL that was never fetched.
func TestFinishedSetExcludesARequestCancelledBeforeItWasMade(t *testing.T) {
	srv := newChainServer(t, "/")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	crawler := newDelayedCheckpointCrawler(t, ctx, 1, func(output.Result) {})

	done := make(chan error, 1)
	go func() { done <- crawler.Crawl(srv.URL) }()

	// the seed is being served; once it returns, its child is queued and the
	// worker takes it and starts its delay
	select {
	case <-srv.blocked:
	case <-time.After(10 * time.Second):
		t.Fatal("the crawl never requested the seed")
	}
	close(srv.release)
	time.Sleep(300 * time.Millisecond)
	cancel()
	// the run ends because it was cancelled, and that is the only error the
	// crawl reports here
	require.ErrorIs(t, <-done, context.Canceled)

	require.Equal(t, []string{"/"}, srv.takeHits(), "the child is never requested")

	seen := crawler.FinishedVisited()
	require.Contains(t, seen, srv.URL, "the seed was requested, so it stays seen")
	require.NotContains(t, seen, srv.URL+"/p0", "a request dropped before it was made is not reported as finished")
}
