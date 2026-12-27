package crawler

import (
	"context"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// A submit control the page keeps disabled until the form is filled is the one
// processForm clicks after the fill, so the queued form is charged to its host
// and judged by that control's label.
func TestWaitForNavigationChargesAFormWhoseSubmitTheFillEnables(t *testing.T) {
	var hosts []string
	crawler := &Crawler{options: Options{AutomaticFormFill: true, WaitRequest: func(_ context.Context, host string) error {
		hosts = append(hosts, host)
		return nil
	}}}
	action := &types.Action{
		Type: types.ActionTypeFillForm,
		Form: &types.HTMLForm{
			Action: "https://example.com/search",
			Elements: []*types.HTMLElement{
				{TagName: "INPUT", Type: "text", XPath: "//form/input", Attributes: map[string]string{"name": "q"}},
				{TagName: "BUTTON", Type: "submit", XPath: "//form/button", TextContent: "Search", Disabled: true},
			},
		},
	}
	require.Equal(t, "https://example.com/search", formSubmitTarget(action.Form))
	require.NoError(t, crawler.waitForNavigation(context.Background(), action, nil))
	require.Equal(t, []string{"example.com"}, hosts, "the submission made after the fill is charged")

	destructive := &types.Action{
		Type: types.ActionTypeFillForm,
		Form: &types.HTMLForm{
			Action: "https://example.com/account/settings",
			Elements: []*types.HTMLElement{
				{TagName: "INPUT", Type: "text", XPath: "//form/input", Attributes: map[string]string{"name": "confirm"}},
				{TagName: "BUTTON", Type: "submit", XPath: "//form/button", TextContent: "Delete account", Disabled: true},
			},
		},
	}
	require.True(t, crawler.refusesAction(destructive), "a destructive control the fill enables is refused")
}

// A formaction the fill adds to the newly enabled submit control decides its
// target, not the stale snapshot or the destructive form action behind it.
func TestLiveSubmitControlUsesItsCurrentFormaction(t *testing.T) {
	form := &types.HTMLForm{Action: "https://example.com/delete"}
	stale := &types.HTMLElement{TagName: "BUTTON", Type: "submit", TextContent: "Search", XPath: "//form/button[1]"}
	require.True(t, isDestructiveForm(form, stale), "the collected snapshot falls back to the destructive form action")

	live := &types.HTMLElement{
		TagName:     "BUTTON",
		Type:        "submit",
		TextContent: "Search",
		XPath:       "//form/button[1]",
		Attributes:  map[string]string{"formaction": "https://example.com/search"},
	}
	require.False(t, liveSubmitIsDestructive(live), "the live safe formaction decides")

	destructive := &types.HTMLElement{
		TagName:     "BUTTON",
		Type:        "submit",
		TextContent: "Search",
		XPath:       "//form/button[1]",
		Attributes:  map[string]string{"formaction": "https://example.com/delete"},
	}
	require.True(t, liveSubmitIsDestructive(destructive), "a live destructive formaction is refused")
	require.True(t, liveSubmitIsDestructive(nil), "a missing live control is not clicked")
}
