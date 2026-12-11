package headless

import (
	"context"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/ratelimit"
	"github.com/stretchr/testify/require"
)

// The headless crawl applies -rl to each navigation. With one token per
// second the second navigation waits for the next token instead of firing at
// once, which is what the browser engine did before this gate existed.
func TestNewWaitRequestAppliesGlobalRateLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	options := &types.CrawlerOptions{
		Options:   &types.Options{},
		RateLimit: ratelimit.New(ctx, 1, time.Second),
	}
	wait := newWaitRequest(options)
	require.NotNil(t, wait)

	require.NoError(t, wait(ctx, "example.com"))

	start := time.Now()
	require.NoError(t, wait(ctx, "example.com"))
	require.GreaterOrEqual(t, time.Since(start), 700*time.Millisecond, "the second navigation waits for the next token")
}

// -rd alone is enough to need the gate.
func TestNewWaitRequestAppliesDelay(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	wait := newWaitRequest(&types.CrawlerOptions{Options: &types.Options{Delay: 1}})
	require.NotNil(t, wait)

	start := time.Now()
	require.NoError(t, wait(ctx, "example.com"))
	require.GreaterOrEqual(t, time.Since(start), 900*time.Millisecond, "the delay is applied before the navigation")
}

// With no limit configured the crawl keeps its previous path.
func TestNewWaitRequestWithoutLimitsIsNil(t *testing.T) {
	require.Nil(t, newWaitRequest(&types.CrawlerOptions{Options: &types.Options{}}))
	require.Nil(t, newWaitRequest(&types.CrawlerOptions{}))
	require.Nil(t, newWaitRequest(nil))
}

// A cancelled crawl does not wait out the delay.
func TestNewWaitRequestStopsOnCancelledCrawl(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	wait := newWaitRequest(&types.CrawlerOptions{Options: &types.Options{Delay: 30}})
	require.NotNil(t, wait)

	cancel()
	start := time.Now()
	require.ErrorIs(t, wait(ctx, "example.com"), context.Canceled)
	require.Less(t, time.Since(start), 5*time.Second)
}

// A crawl that ends while it waits for a token must not take the token with it.
// The take is context-aware, so a cancelled wait returns without spending one,
// and the next navigation still finds it there.
func TestNewWaitRequestDoesNotSpendATokenOnACancelledCrawl(t *testing.T) {
	limiter := ratelimit.New(context.Background(), 1, time.Hour)
	wait := newWaitRequest(&types.CrawlerOptions{Options: &types.Options{}, RateLimit: limiter})
	require.NotNil(t, wait)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.ErrorIs(t, wait(ctx, "example.com"), context.Canceled)

	require.Never(t, func() bool { return !limiter.CanTake() }, 100*time.Millisecond, 10*time.Millisecond,
		"a cancelled wait must not consume a token")
}
