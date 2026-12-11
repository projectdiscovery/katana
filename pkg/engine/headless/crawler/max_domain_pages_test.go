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

// formFillAction is the action FindNavigations queues for a form: the form and
// its elements, with the form's action already resolved against the page.
func formFillAction(form *types.HTMLForm) *types.Action {
	return &types.Action{Type: types.ActionTypeFillForm, Form: form}
}

// submitInput is a submit control as getAllForms collects it: its attributes
// include a formaction when it carries one, and it names an XPath the crawl
// clicks.
func submitInput(xpath string, attrs map[string]string) *types.HTMLElement {
	return &types.HTMLElement{TagName: "INPUT", Type: "submit", XPath: xpath, Attributes: attrs}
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
	c := &Crawler{options: Options{MaxDomainPages: 1, AutomaticFormFill: true}}

	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/")), "the seed is allowed")
	require.False(t, c.allowsNavigation(linkClickAction("https://example.com/a")),
		"a link click on a page of the host is past the budget")
	require.False(t, c.allowsNavigation(formFillAction(&types.HTMLForm{
		Action:   "https://example.com/f",
		Elements: []*types.HTMLElement{submitInput("//input[1]", nil)},
	})), "a form submission navigates and is charged")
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

// A form is submitted with its first submit control, and a formaction on that
// control overrides the form's action, so the slot is spent on the host the
// browser is actually sent to.
func TestAllowsNavigationChargesTheSubmittersFormAction(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 1, AutomaticFormFill: true}}
	form := &types.HTMLForm{
		Action: "https://a.test/search",
		Elements: []*types.HTMLElement{
			{TagName: "INPUT", Type: "text", XPath: "//input[1]", Attributes: map[string]string{"name": "q"}},
			submitInput("//input[2]", map[string]string{"formaction": "https://b.test/next"}),
		},
	}

	require.True(t, c.allowsNavigation(formFillAction(form)))
	require.EqualValues(t, 1, spentPages(c, "b.test"), "the submitter's formaction is the destination")
	require.EqualValues(t, 0, spentPages(c, "a.test"), "the form action is overridden and spends nothing")

	// a relative formaction stays on the host the form action already names
	relative := &types.HTMLForm{
		Action:   "https://a.test/search",
		Elements: []*types.HTMLElement{submitInput("//input[1]", map[string]string{"formaction": "?confirm=1"})},
	}
	require.True(t, c.allowsNavigation(formFillAction(relative)))
	require.EqualValues(t, 1, spentPages(c, "a.test"))
}

// With automatic form filling off processForm returns before it submits
// anything, so a queued form loads no page and must not spend a slot: the seed
// keeps its second slot for a link that does navigate.
func TestAllowsNavigationDoesNotChargeFormsWhenFormFillIsOff(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 2}}

	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/")))
	require.True(t, c.allowsNavigation(formFillAction(&types.HTMLForm{Action: "https://example.com/form"})))
	require.True(t, c.allowsNavigation(linkClickAction("https://example.com/a")), "the link still has the second slot")
	require.EqualValues(t, 2, spentPages(c, "example.com"), "only the seed and the link were charged")
}

// The queue charges the href it collected, but a hidden link loads the live
// href, which the page can rewrite in between. The charge follows the
// destination that is loaded: the collected host gets its page back, and the
// live host pays for the page it serves.
func TestReconcileDomainPageFollowsTheLiveTarget(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 1}}

	require.True(t, c.allowsNavigation(linkClickAction("https://a.test/hidden")), "the queue charged the collected target")
	require.EqualValues(t, 1, spentPages(c, "a.test"))

	require.True(t, c.reconcileDomainPage("https://a.test/hidden", "https://b.test/next"))
	require.EqualValues(t, 0, spentPages(c, "a.test"), "the page a.test never served is returned")
	require.EqualValues(t, 1, spentPages(c, "b.test"), "the live host pays for its page")

	// the same host was charged once already, so the reconcile changes nothing
	require.True(t, c.reconcileDomainPage("https://b.test/next", "https://b.test/other"))
	require.EqualValues(t, 1, spentPages(c, "b.test"))
}

// A live target on a host that has spent its budget is not loaded: the crawl
// already visited that many pages of it.
func TestReconcileDomainPageStopsALiveTargetPastTheLimit(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 1}}

	require.True(t, c.allowsNavigation(loadURLAction("https://b.test/")))
	require.True(t, c.allowsNavigation(linkClickAction("https://a.test/hidden")))
	require.False(t, c.reconcileDomainPage("https://a.test/hidden", "https://b.test/next"))
	require.EqualValues(t, 0, spentPages(c, "a.test"), "the collected target is returned when the live one is refused")
	require.False(t, c.allowsNavigation(linkClickAction("https://b.test/other")), "b.test stays at its cap")
}

// A form without a submit control is filled and never submitted: processForm
// clicks nothing, so the action sends no request and spends no page. Charging it
// took the seed's last slot and dropped the link that follows.
func TestAllowsNavigationDoesNotChargeFormsWithoutASubmitControl(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 2, AutomaticFormFill: true}}
	form := &types.HTMLForm{
		Action: "https://example.com/search",
		Elements: []*types.HTMLElement{
			{TagName: "INPUT", Type: "text", XPath: "//form/input", Attributes: map[string]string{"name": "q"}},
		},
	}

	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/")))
	require.True(t, c.allowsNavigation(formFillAction(form)), "a form that submits nothing spends nothing")
	require.True(t, c.allowsNavigation(linkClickAction("https://example.com/a")), "the link still has the second slot")
	require.EqualValues(t, 2, spentPages(c, "example.com"), "only the seed and the link were charged")
}

// A reservation the cap refuses leaves the count where it was. Counting it would
// put the host at cap+1, and a later refund for that host would then leave it at
// the cap, closing a host that only ever served one page.
func TestRefusedReservationLeavesTheCountAtTheCap(t *testing.T) {
	c := &Crawler{options: Options{MaxDomainPages: 2}}

	require.True(t, c.allowsNavigation(linkClickAction("https://example.com/a")))
	require.True(t, c.allowsNavigation(linkClickAction("https://example.com/b")))
	require.False(t, c.allowsNavigation(linkClickAction("https://example.com/c")), "the cap is spent")
	require.EqualValues(t, 2, spentPages(c, "example.com"), "a refused reservation is not a page the crawl visited")

	c.releaseDomainPage("example.com")
	require.True(t, c.allowsNavigation(linkClickAction("https://example.com/d")), "the refunded slot is usable again")
	require.EqualValues(t, 2, spentPages(c, "example.com"))
}

// -interactive skips the root load when the host has already spent its -mdp
// budget.
func TestInteractiveCrawlSkipsRootPastMaxDomainPages(t *testing.T) {
	c := &Crawler{
		options: Options{MaxDomainPages: 1},
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	require.True(t, c.allowsNavigation(loadURLAction("https://example.com/")))
	require.NoError(t, c.crawlInteractive(context.Background(), "https://example.com/second"))
	require.EqualValues(t, 1, spentPages(c, "example.com"))
}
