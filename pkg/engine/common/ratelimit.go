package common

import (
	"strings"

	"github.com/projectdiscovery/katana/pkg/types"
)

// TakeRateLimits waits for the rate limits of options for host, for each one
// that is set: -rl, -rlm and the per-host limit. It is what a caller that does
// not hold a Shared takes, which is the headless engine: its crawl loads pages
// through the browser and never went through a Shared, so -rl did not bound it
// while the standard and hybrid engines were bounded.
func TakeRateLimits(options *types.CrawlerOptions, host string) {
	if options == nil {
		return
	}
	if options.RateLimit != nil {
		options.RateLimit.Take()
	}
	if options.RateLimitMinute != nil {
		options.RateLimitMinute.Take()
	}
	if options.HostRateLimit != nil {
		_ = options.HostRateLimit.Take(strings.ToLower(host))
	}
}
