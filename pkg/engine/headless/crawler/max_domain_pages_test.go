package crawler

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func loadURLAction(rawURL string) *types.Action {
	return &types.Action{Type: types.ActionTypeLoadURL, Input: rawURL}
}

// linkClickAction is the action FindNavigations queues for an anchor: the
// element carries the resolved target and the action carries no URL.
func linkClickAction(href string) *types.Action {
	return &types.Action{Type: types.ActionTypeLeftClick, Element: &types.HTMLElement{Href: href}}
}

// buttonClickAction is a click on a button, which names no target.
func buttonClickAction() *types.Action {
	return &types.Action{Type: types.ActionTypeLeftClick, Element: &types.HTMLElement{}}
}

func spentPages(c *Crawler, host string) int64 {
	val, ok := c.domainPages.Load(host)
	if !ok {
		return 0
	}
	return val.(*atomic.Int64).Load()
}

// -mdp stops the crawl navigating to more pages of a host than it was given.
func TestAllowsNavigationStopsDiscoveredPagesAtMaxDomainPages(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 1}}

	// the seed spends the first slot
	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/")), "the seed is allowed")
	require.False(t, c.allowsNavigation(linkClickAction("https://example.com/a")), "the first discovered page is past the limit")
	require.False(t, c.allowsNavigation(linkClickAction("https://example.com/b")))

	// the budget is per host
	require.True(t, c.allowsNavigation(linkClickAction("https://other.test/a")))
}

func TestAllowsNavigationWithoutLimit(t *testing.T) {
	c := &Crawler{}
	for i := 0; i < 50; i++ {
		require.True(t, c.allowsNavigation(linkClickAction("https://example.com/page")))
	}
}

// A link click carries its target on the element and a form fill carries the
// form's action, so both spend a slot. A button names no target and spends
// nothing: charging it took a page from the host the click was made on.
func TestAllowsNavigationChargesTheTargetNotTheActionType(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 1}}

	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/")), "the seed is allowed")
	require.False(t, c.allowsNavigation(linkClickAction("https://example.com/a")),
		"a link click on a page of the host is past the budget")
	require.False(t, c.allowsNavigation(&types.Action{Type: types.ActionTypeFillForm, Form: &types.HTMLForm{Action: "https://example.com/f"}}),
		"a form submission navigates and is charged")
	require.True(t, c.allowsNavigation(&types.Action{Type: types.ActionTypeScroll}), "an action that navigates nowhere is not charged")
}

// A button click names no URL, so it spends nothing even when the host's budget
// is already spent: the seed page still follows its links.
func TestAllowsNavigationDoesNotChargeButtons(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 2}}

	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/")))
	require.True(t, c.allowsNavigation(buttonClickAction()), "a button spends nothing")
	require.True(t, c.allowsNavigation(linkClickAction("https://example.com/a")), "the link still has the second slot")
	require.EqualValues(t, 2, spentPages(c, "example.com"), "only the seed and the link were charged")
}

// Identities of one crawl share the -mdp budget: the second identity cannot
// navigate to a page the first one already spent the host's last slot on.
func TestAllowsNavigationSharesBudgetAcrossIdentities(t *testing.T) {
	shared := &sync.Map{}
	first := &Crawler{options: Options{MaxDomainPages: 2, DomainPages: shared}}
	second := &Crawler{options: Options{MaxDomainPages: 2, DomainPages: shared}}

	require.True(t, first.allowsNavigation(loadURLAction("https://example.com/")))
	require.True(t, second.allowsNavigation(linkClickAction("https://example.com/a")))
	require.False(t, first.allowsNavigation(linkClickAction("https://example.com/b")), "the host budget of two is spent across identities")
}

// A replayed step is not charged. Shortest-path navigation and -rewalk-sample
// replay their steps through executeCrawlStateAction, and spending a slot there
// would spend pages the crawl already visited: once the host is at the cap the
// replay is skipped and lands on the wrong page.
func TestReplayStepsDoNotSpendTheBudget(t *testing.T) {
	c := &Crawler{
		options: Options{MaxDomainPages: 2},
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/")))
	require.EqualValues(t, 1, spentPages(c, "example.com"))

	// a replayed step: the page is nil because the replay itself is not what is
	// under test, only what it charges
	func() {
		defer func() { _ = recover() }()
		_ = c.executeCrawlStateAction(context.Background(), linkClickAction("https://example.com/a"), nil)
	}()

	require.EqualValues(t, 1, spentPages(c, "example.com"), "a replayed step must not spend a page")
}
