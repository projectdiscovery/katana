package types

import (
	"fmt"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/engine/headless/cartography"
)

// ApplyCrawlStrategy overlays a named -crawl-strategy preset onto unset fields
// of options. Any flag present in options.ExplicitFlags is preserved.
// Empty CrawlStrategy is a no-op. Requires headless, hybrid, or -cwu.
func ApplyCrawlStrategy(options *Options) error {
	if options == nil || options.CrawlStrategy == "" {
		return nil
	}
	if !options.Headless && !options.HeadlessHybrid && options.ChromeWSUrl == "" {
		return fmt.Errorf("-crawl-strategy requires -headless, -hh, or -cwu")
	}
	s, err := cartography.ParseStrategy(options.CrawlStrategy)
	if err != nil {
		return err
	}
	cfg := cartography.ConfigFor(s)
	if !flagExplicit(options.ExplicitFlags, "page-load-strategy", "pls") {
		options.PageLoadStrategy = cfg.PageLoadStrategy
	}
	if !flagExplicit(options.ExplicitFlags, "dom-wait-time", "dwt") {
		options.DOMWaitTime = cfg.DOMWaitTime
	}
	if !flagExplicit(options.ExplicitFlags, "depth", "d") {
		options.MaxDepth = cfg.MaxDepth
	}
	if !flagExplicit(options.ExplicitFlags, "explosion-budget") {
		options.ExplosionBudget = cfg.ExplosionBudget
	}
	if !flagExplicit(options.ExplicitFlags, "explosion-hamming") {
		options.ExplosionHamming = cfg.ExplosionHamming
	}
	if !flagExplicit(options.ExplicitFlags, "rewalk-sample") {
		options.RewalkSample = cfg.RewalkSample
	}
	if !flagExplicit(options.ExplicitFlags, "filter-similar", "fsu") {
		options.FilterSimilar = cfg.FilterSimilarURLs
	}
	gologger.Warning().Msgf(
		"crawl-strategy %q active: depth=%d page-load=%s dom-wait=%ds rewalk=%d explosion-budget=%d filter-similar=%t",
		s, options.MaxDepth, options.PageLoadStrategy, options.DOMWaitTime, options.RewalkSample, options.ExplosionBudget, options.FilterSimilar,
	)
	return nil
}

func flagExplicit(explicit map[string]bool, names ...string) bool {
	for _, n := range names {
		if explicit[n] {
			return true
		}
	}
	return false
}
