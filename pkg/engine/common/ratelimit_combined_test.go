package common

import (
	"context"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/ratelimit"
	"github.com/stretchr/testify/require"
)

// A global limit set next to a per-host limit used to be dropped: the
// per-host limiter was used and the global one was never taken.
func TestTakeRateLimits_GlobalLimitAppliesWithHostLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	global := ratelimit.New(ctx, 1, 400*time.Millisecond)
	defer global.Stop()
	host := ratelimit.NewAutoLimiter(ctx, ratelimit.WithMaxCount(1000), ratelimit.WithDuration(time.Second))
	defer host.Stop()

	shared, _ := newTestShared(2, func(o *types.Options) {})
	shared.Options.RateLimit = global
	shared.Options.HostRateLimit = host

	start := time.Now()
	for i := 0; i < 4; i++ {
		shared.TakeRateLimits("a.example.com")
	}
	// four takes at one per 400ms need at least three full windows
	require.GreaterOrEqual(t, time.Since(start), 1100*time.Millisecond)
}

// The per-minute global limit bounds dispatch on its own; it is not replaced
// by the per-second one, so a slow per-minute limit still paces the crawl.
func TestTakeRateLimits_MinuteLimitAppliesWithSecondLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	perSecond := ratelimit.New(ctx, 1000, time.Second)
	defer perSecond.Stop()
	perMinute := ratelimit.New(ctx, 1, 400*time.Millisecond)
	defer perMinute.Stop()

	shared, _ := newTestShared(2, func(o *types.Options) {})
	shared.Options.RateLimit = perSecond
	shared.Options.RateLimitMinute = perMinute

	start := time.Now()
	for i := 0; i < 4; i++ {
		shared.TakeRateLimits("a.example.com")
	}
	require.GreaterOrEqual(t, time.Since(start), 1100*time.Millisecond)
}

func TestTakeRateLimits_NoLimits(t *testing.T) {
	shared, _ := newTestShared(2, func(o *types.Options) {})
	shared.Options.RateLimit = nil
	shared.Options.RateLimitMinute = nil
	shared.Options.HostRateLimit = nil
	shared.TakeRateLimits("a.example.com")
}
