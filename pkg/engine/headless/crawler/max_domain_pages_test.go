package crawler

import (
	"sync"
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
	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/"), "example.com"), "the seed is allowed")
	require.False(t, c.allowsNavigation(loadURLAction("https://example.com/a"), "example.com"), "the first discovered page is past the limit")
	require.False(t, c.allowsNavigation(loadURLAction("https://example.com/b"), "example.com"))

	// the budget is per host
	require.True(t, c.allowsNavigation(loadURLAction("https://other.test/a"), "other.test"))
}

func TestAllowsNavigationWithoutLimit(t *testing.T) {
	c := &Crawler{}
	for i := 0; i < 50; i++ {
		require.True(t, c.allowsNavigation(loadURLAction("https://example.com/page"), "example.com"))
	}
}

// A click and a form submission navigate, so they spend the budget too: a
// budget spent only on the load_url action capped the seed and nothing else.
func TestAllowsNavigationGatesClicksAndFormFills(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 1}}

	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/"), "example.com"), "the seed is allowed")
	require.False(t, c.allowsNavigation(&types.Action{Type: types.ActionTypeLeftClick, Input: "https://example.com/a"}, "example.com"),
		"a click on a page of the host is past the budget")
	require.False(t, c.allowsNavigation(&types.Action{Type: types.ActionTypeFillForm, Input: "https://example.com/f"}, "example.com"))
	require.True(t, c.allowsNavigation(&types.Action{Type: types.ActionTypeLeftClick, Input: "https://other.test/a"}, "other.test"),
		"another host has its own budget")
	require.True(t, c.allowsNavigation(&types.Action{Type: types.ActionTypeScroll}, ""), "an action that navigates nowhere is not charged")
}

// Identities of one crawl share the -mdp budget: the second identity cannot
// navigate to a page the first one already spent the host's last slot on.
func TestAllowsNavigationSharesBudgetAcrossIdentities(t *testing.T) {
	shared := &sync.Map{}
	first := &Crawler{options: Options{MaxDomainPages: 2, DomainPages: shared}}
	second := &Crawler{options: Options{MaxDomainPages: 2, DomainPages: shared}}

	require.True(t, first.allowsNavigation(loadURLAction("https://example.com/"), "example.com"), "the seed is allowed")
	require.True(t, second.allowsNavigation(loadURLAction("https://example.com/a"), "example.com"), "the second slot is allowed")
	require.False(t, first.allowsNavigation(loadURLAction("https://example.com/b"), "example.com"), "the host budget of two is spent across identities")
}
