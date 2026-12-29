package common

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/katana/pkg/types"
)

// crawlerOptionsFor builds the options a run with the given flag values has,
// which is where the limiters are created.
func crawlerOptionsFor(t *testing.T, mutate func(*types.Options)) *types.CrawlerOptions {
	t.Helper()

	options := types.DefaultOptions
	mutate(&options)

	crawlerOptions, err := types.NewCrawlerOptions(&options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawlerOptions.Close() })

	return crawlerOptions
}

// A limit that is set is waited for, so the headless engine is bounded the way
// the other engines are.
func TestTakeRateLimitsWaitsForTheGlobalLimit(t *testing.T) {
	options := crawlerOptionsFor(t, func(options *types.Options) {
		options.RateLimit = 1
	})
	require.NotNil(t, options.RateLimit)

	start := time.Now()
	TakeRateLimits(options, "example.com")
	TakeRateLimits(options, "example.com")
	elapsed := time.Since(start)

	require.GreaterOrEqual(t, elapsed, 900*time.Millisecond, "the second page load waits for the first token's window")
}

// A run with no limit set waits for nothing, which is what a library caller
// that sets none gets.
func TestTakeRateLimitsWithoutALimitReturnsAtOnce(t *testing.T) {
	options := crawlerOptionsFor(t, func(_ *types.Options) {})

	start := time.Now()
	for range 10 {
		TakeRateLimits(options, "example.com")
	}
	require.Less(t, time.Since(start), 100*time.Millisecond)
}

// The per-host limit is taken for the host alone, so the same host on another
// port shares its budget.
func TestTakeRateLimitsPerHost(t *testing.T) {
	options := crawlerOptionsFor(t, func(options *types.Options) {
		options.HostRateLimit = 1
	})
	require.NotNil(t, options.HostRateLimit)

	start := time.Now()
	TakeRateLimits(options, "Example.COM")
	TakeRateLimits(options, "example.com")
	elapsed := time.Since(start)

	require.GreaterOrEqual(t, elapsed, 900*time.Millisecond, "one host shares one budget whatever case it is written in")
}
