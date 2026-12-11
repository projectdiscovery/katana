package crawler

import (
	"context"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// queuedLoad is the action the crawl queues for a page to load.
func queuedLoad(rawURL string) *types.Action {
	return &types.Action{Type: types.ActionTypeLoadURL, Input: rawURL}
}

// queuedLink is the action FindNavigations queues for an anchor: the element
// carries the resolved target and the action carries no URL.
func queuedLink(href string) *types.Action {
	return &types.Action{Type: types.ActionTypeLeftClick, Element: &types.HTMLElement{TagName: "A", Href: href}}
}

// queuedButton is a click on a control that names no target.
func queuedButton() *types.Action {
	return &types.Action{Type: types.ActionTypeLeftClick, Element: &types.HTMLElement{TagName: "BUTTON"}}
}

// queuedForm is the action the crawl queues for a form.
func queuedForm(action string) *types.Action {
	return &types.Action{
		Type: types.ActionTypeFillForm,
		Form: &types.HTMLForm{
			Action:   action,
			Elements: []*types.HTMLElement{{TagName: "INPUT", Type: "submit", XPath: "//form/input[@type=submit]"}},
		},
	}
}

// A link whose target is on another host is charged that host, so the page's
// own bucket is not what -hrl counts.
func TestWaitForNavigationChargesTheLinkTargetHost(t *testing.T) {
	var hosts []string
	crawler := &Crawler{options: Options{AutomaticFormFill: true, WaitRequest: func(_ context.Context, host string) error {
		hosts = append(hosts, host)
		return nil
	}}}
	require.NoError(t, crawler.waitForNavigation(context.Background(), queuedLink("https://example.com/a"), nil))
	require.Equal(t, []string{"example.com"}, hosts, "a click is charged the host its link requests")

	hosts = nil
	require.NoError(t, crawler.waitForNavigation(context.Background(), queuedForm("https://example.com/search"), nil))
	require.Equal(t, []string{"example.com"}, hosts, "a form is charged the host it submits to")

	hosts = nil
	require.NoError(t, crawler.waitForNavigation(context.Background(), queuedLoad("https://sub.example.com/a?b=1"), nil))
	require.Equal(t, []string{"sub.example.com"}, hosts, "a page load is charged its own host")

	// a control that names no target has none to read, and no page is open here
	// to answer for it
	hosts = nil
	require.NoError(t, crawler.waitForNavigation(context.Background(), queuedButton(), nil))
	require.Equal(t, []string{""}, hosts)
}
