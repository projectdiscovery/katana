package crawler

import (
	"context"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// The crawl's request limits have to cover the actions a browser crawl reaches
// the site with, not only the seed's page load. A link on a page is queued as a
// click and a form as a fill, so gating the load_url action alone left every
// page after the seed unthrottled.
func TestWaitForNavigationCoversEveryActionThatRequests(t *testing.T) {
	var hosts []string
	crawler := &Crawler{options: Options{AutomaticFormFill: true, WaitRequest: func(_ context.Context, host string) error {
		hosts = append(hosts, host)
		return nil
	}}}

	// the shapes FindNavigations queues: a click carries its target on the
	// element and a form carries it on the form, never on the action's Input
	for _, action := range []*types.Action{
		{Type: types.ActionTypeLoadURL, Input: "https://example.com/"},
		{Type: types.ActionTypeLeftClick, Element: &types.HTMLElement{TagName: "A", Href: "https://example.com/a"}},
		{Type: types.ActionTypeLeftClickDown, Element: &types.HTMLElement{TagName: "A", Href: "https://example.com/b"}},
		{Type: types.ActionTypeFillForm, Form: &types.HTMLForm{
			Action:   "https://example.com/f",
			Elements: []*types.HTMLElement{{TagName: "INPUT", Type: "submit", XPath: "//form/input[@type=submit]"}},
		}},
	} {
		require.NoError(t, crawler.waitForNavigation(context.Background(), action, nil), action.Type)
	}
	require.Equal(t, []string{"example.com", "example.com", "example.com", "example.com"}, hosts,
		"a click and a form submission are requests to the site exactly as a page load is")

	require.NoError(t, crawler.waitForNavigation(context.Background(), nil, nil))
	require.Len(t, hosts, 4, "an action that sends nothing is not charged")
}

// Without a configured limit the gate stays out of the way, so the crawl keeps
// its current path.
func TestWaitForNavigationWithoutLimitsIsNoop(t *testing.T) {
	crawler := &Crawler{}
	require.NoError(t, crawler.waitForNavigation(context.Background(), &types.Action{Type: types.ActionTypeLoadURL, Input: "https://example.com/"}, nil))
}
