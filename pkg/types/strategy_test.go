package types

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestApplyCrawlStrategy(t *testing.T) {
	t.Parallel()
	opts := &Options{CrawlStrategy: "fast", Headless: true, MaxDepth: 99}
	require.NoError(t, ApplyCrawlStrategy(opts))
	require.Equal(t, 2, opts.MaxDepth)
	require.Equal(t, "domcontentloaded", opts.PageLoadStrategy)
	require.Equal(t, 1, opts.DOMWaitTime)
	require.True(t, opts.FilterSimilar)
	require.Equal(t, 0, opts.RewalkSample)

	opts = &Options{CrawlStrategy: "thorough", Headless: true, FilterSimilar: true}
	require.NoError(t, ApplyCrawlStrategy(opts))
	require.Equal(t, 5, opts.MaxDepth)
	require.Equal(t, "heuristic", opts.PageLoadStrategy)
	require.Equal(t, 3, opts.RewalkSample)
	require.Equal(t, 3, opts.ExplosionBudget)
	require.False(t, opts.FilterSimilar)

	// Hybrid mode skips headless-only rewalk and explosion settings.
	opts = &Options{CrawlStrategy: "thorough", HeadlessHybrid: true, FilterSimilar: true}
	require.NoError(t, ApplyCrawlStrategy(opts))
	require.Equal(t, 5, opts.MaxDepth)
	require.Equal(t, "heuristic", opts.PageLoadStrategy)
	require.Equal(t, 0, opts.RewalkSample)
	require.Equal(t, 0, opts.ExplosionBudget)
	require.Equal(t, 0, opts.ExplosionHamming)
	require.False(t, opts.FilterSimilar)

	opts = &Options{CrawlStrategy: "balanced", ChromeWSUrl: "ws://localhost:9222"}
	require.NoError(t, ApplyCrawlStrategy(opts))
	require.Equal(t, 3, opts.MaxDepth)
	require.Equal(t, 0, opts.RewalkSample)

	require.NoError(t, ApplyCrawlStrategy(&Options{}))
	require.Error(t, ApplyCrawlStrategy(&Options{CrawlStrategy: "nope", Headless: true}))
	require.Error(t, ApplyCrawlStrategy(&Options{CrawlStrategy: "fast"}))
}

func TestApplyCrawlStrategy_SkipsPresetRewalkOnPersistentProfile(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		opts *Options
	}{
		{"cwu", &Options{CrawlStrategy: "thorough", ChromeWSUrl: "ws://localhost:9222"}},
		{"chrome-data-dir", &Options{CrawlStrategy: "thorough", Headless: true, ChromeDataDir: "/tmp/profile"}},
		{"headless-options-user-data-dir", &Options{CrawlStrategy: "balanced", Headless: true, HeadlessOptionalArguments: []string{"user-data-dir=/tmp/profile"}}},
		{"headless-options-double-dash-user-data-dir", &Options{CrawlStrategy: "thorough", Headless: true, HeadlessOptionalArguments: []string{"--user-data-dir=/tmp/profile"}}},
		{"headless-options-single-dash-user-data-dir", &Options{CrawlStrategy: "thorough", Headless: true, HeadlessOptionalArguments: []string{"-user-data-dir=/tmp/profile"}}},
		{"headless-options-bare-double-dash-user-data-dir", &Options{CrawlStrategy: "thorough", Headless: true, HeadlessOptionalArguments: []string{"--user-data-dir"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, ApplyCrawlStrategy(tc.opts))
			require.Equal(t, 0, tc.opts.RewalkSample)
		})
	}

	// Explicit -rewalk-sample opt-in is preserved on attached/persistent profiles.
	explicit := &Options{
		CrawlStrategy: "thorough",
		ChromeWSUrl:   "ws://localhost:9222",
		RewalkSample:  2,
		ExplicitFlags: map[string]bool{"rewalk-sample": true},
	}
	require.NoError(t, ApplyCrawlStrategy(explicit))
	require.Equal(t, 2, explicit.RewalkSample)
}

func TestApplyCrawlStrategy_PreservesExplicitFlags(t *testing.T) {
	t.Parallel()
	opts := &Options{
		CrawlStrategy:    "thorough",
		Headless:         true,
		MaxDepth:         1,
		PageLoadStrategy: "load",
		DOMWaitTime:      9,
		FilterSimilar:    true,
		ExplicitFlags: map[string]bool{
			"d":   true,
			"pls": true,
			"dwt": true,
			"fsu": true,
		},
	}
	require.NoError(t, ApplyCrawlStrategy(opts))
	require.Equal(t, 1, opts.MaxDepth)
	require.Equal(t, "load", opts.PageLoadStrategy)
	require.Equal(t, 9, opts.DOMWaitTime)
	require.True(t, opts.FilterSimilar)
	// Unset flags still receive preset defaults.
	require.Equal(t, 3, opts.RewalkSample)
	require.Equal(t, 3, opts.ExplosionBudget)
}
