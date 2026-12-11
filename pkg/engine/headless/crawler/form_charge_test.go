package crawler

import (
	"context"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// A form the destructive guard drops is not submitted, so it sends no request
// and must not spend a token or a delay. The verdict is reached from the form
// the action carries, so the gate can ask it before the page is touched.
func TestWaitForNavigationSkipsFormsTheDestructiveGuardRefuses(t *testing.T) {
	var hosts []string
	crawler := &Crawler{options: Options{AutomaticFormFill: true, WaitRequest: func(_ context.Context, host string) error {
		hosts = append(hosts, host)
		return nil
	}}}
	refused := &types.Action{
		Type:  types.ActionTypeFillForm,
		Input: "https://example.com/account/delete",
		Form: &types.HTMLForm{
			Action:   "https://example.com/account/delete",
			Elements: []*types.HTMLElement{{TagName: "INPUT", Type: "text", XPath: "//form/input", Attributes: map[string]string{"name": "a"}}},
		},
	}

	require.NoError(t, crawler.waitForNavigation(context.Background(), refused, nil))
	require.Empty(t, hosts, "a form the destructive guard drops sends no request")

	crawler.options.AllowDestructiveActions = true
	require.NoError(t, crawler.waitForNavigation(context.Background(), refused, nil))
	require.Equal(t, []string{"example.com"}, hosts, "the same form is a request when it is allowed")

	crawler.options.AllowDestructiveActions = false
	ordinary := &types.Action{
		Type:  types.ActionTypeFillForm,
		Input: "https://example.com/search",
		Form: &types.HTMLForm{
			Action:   "https://example.com/search",
			Elements: []*types.HTMLElement{{TagName: "INPUT", Type: "text", XPath: "//form/input", Attributes: map[string]string{"name": "q"}}},
		},
	}
	require.NoError(t, crawler.waitForNavigation(context.Background(), ordinary, nil))
	require.Equal(t, []string{"example.com", "example.com"}, hosts, "an ordinary form is charged as before")

	// a submit control that names a destructive action of its own is refused too
	button := &types.Action{
		Type:  types.ActionTypeFillForm,
		Input: "https://example.com/search",
		Form: &types.HTMLForm{
			Action: "https://example.com/search",
			Elements: []*types.HTMLElement{
				{TagName: "INPUT", Type: "text", XPath: "//form/input", Attributes: map[string]string{"name": "q"}},
				{TagName: "BUTTON", Type: "submit", XPath: "//form/button", TextContent: "Delete account"},
			},
		},
	}
	require.NoError(t, crawler.waitForNavigation(context.Background(), button, nil))
	require.Len(t, hosts, 2, "a form submitted through a destructive control is not charged either")
}
