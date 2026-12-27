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
