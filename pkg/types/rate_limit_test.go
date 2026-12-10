package types

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A per-host limit replaces the global one, so the global limiter is only
// built when the user asked for a global limit too. -rate-limit defaults to
// 150, so NewCrawlerOptions has to look at the flags that were set, not only
// at the values.
func TestNewCrawlerOptionsRateLimits(t *testing.T) {
	tests := []struct {
		name        string
		options     *Options
		wantGlobal  bool
		wantMinute  bool
		wantHostLim bool
	}{
		{
			name:        "host limit only replaces the global limit",
			options:     &Options{HostRateLimit: 10, RateLimit: 150, ExplicitFlags: map[string]bool{"host-rate-limit": true}},
			wantHostLim: true,
		},
		{
			name:        "global limit set next to a host limit applies too",
			options:     &Options{HostRateLimit: 10, RateLimit: 5, ExplicitFlags: map[string]bool{"rate-limit": true, "host-rate-limit": true}},
			wantGlobal:  true,
			wantHostLim: true,
		},
		{
			name:        "rate-limit-minute set next to a host limit applies too",
			options:     &Options{HostRateLimit: 10, RateLimit: 150, RateLimitMinute: 30, ExplicitFlags: map[string]bool{"rate-limit-minute": true}},
			wantGlobal:  true,
			wantMinute:  true,
			wantHostLim: true,
		},
		{
			name:       "no limits keeps the default global limit",
			options:    &Options{RateLimit: 150, ExplicitFlags: map[string]bool{}},
			wantGlobal: true,
		},
		{
			// Options built without the CLI flag bookkeeping count a non-zero
			// limit as asked for.
			name:        "programmatic options keep both limits",
			options:     &Options{HostRateLimit: 10, RateLimit: 5},
			wantGlobal:  true,
			wantHostLim: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			crawlerOpts, err := NewCrawlerOptions(tt.options)
			require.NoError(t, err)
			defer func() { _ = crawlerOpts.Close() }()
			require.Equal(t, tt.wantGlobal, crawlerOpts.RateLimit != nil, "global per-second limiter")
			require.Equal(t, tt.wantMinute, crawlerOpts.RateLimitMinute != nil, "global per-minute limiter")
			require.Equal(t, tt.wantHostLim, crawlerOpts.HostRateLimit != nil, "per-host limiter")
		})
	}
}
