package crawler

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func loadURLAction(rawURL string) *types.Action {
	return &types.Action{Type: types.ActionTypeLoadURL, Input: rawURL}
}

// -mdp stops the crawl navigating to more pages of a host than it was given.
func TestAllowsNavigationStopsDiscoveredPagesAtMaxDomainPages(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 1}}

	// the seed spends the first slot
	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/")), "the seed is allowed")
	require.False(t, c.allowsNavigation(loadURLAction("https://example.com/a")), "the first discovered page is past the limit")
	require.False(t, c.allowsNavigation(loadURLAction("https://example.com/b")))

	// the budget is per host
	require.True(t, c.allowsNavigation(loadURLAction("https://other.test/a")))
}

func TestAllowsNavigationWithoutLimit(t *testing.T) {
	c := &Crawler{}
	for i := 0; i < 50; i++ {
		require.True(t, c.allowsNavigation(loadURLAction("https://example.com/page")))
	}
}

// A rewalk replays its path steps through executeCrawlStateAction instead of
// the crawl queue, so an exhausted -mdp budget leaves the steps it replays
// alone: a click is never a navigation the queue gates.
func TestAllowsNavigationDoesNotGateRewalkSteps(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 1}}

	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/")), "the seed is allowed")
	require.False(t, c.allowsNavigation(loadURLAction("https://example.com/a")), "the budget is spent")
	require.True(t, c.allowsNavigation(&types.Action{Type: types.ActionTypeLeftClick, Input: "#next"}), "a replayed click step is not gated")
}
