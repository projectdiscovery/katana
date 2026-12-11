package crawler

import (
	"context"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// A click the destructive guard drops never reaches the browser, so it sends no
// request and must not spend a token or a delay. The guard runs before the
// element is resolved, so the gate can reach the same verdict.
func TestWaitForNavigationSkipsClicksTheDestructiveGuardRefuses(t *testing.T) {
	var hosts []string
	crawler := &Crawler{options: Options{WaitRequest: func(_ context.Context, host string) error {
		hosts = append(hosts, host)
		return nil
	}}}
	refused := &types.Action{
		Type:    types.ActionTypeLeftClick,
		Input:   "https://example.com/account/delete",
		Element: &types.HTMLElement{TagName: "BUTTON", TextContent: "Delete account"},
	}

	require.NoError(t, crawler.waitForNavigation(context.Background(), refused, nil))
	require.Empty(t, hosts, "a click the destructive guard drops sends no request")

	crawler.options.AllowDestructiveActions = true
	require.NoError(t, crawler.waitForNavigation(context.Background(), refused, nil))
	require.Equal(t, []string{"example.com"}, hosts, "the same click is a request when it is allowed")

	crawler.options.AllowDestructiveActions = false
	ordinary := &types.Action{
		Type:    types.ActionTypeLeftClick,
		Input:   "https://example.com/a",
		Element: &types.HTMLElement{TagName: "A", TextContent: "Read more"},
	}
	require.NoError(t, crawler.waitForNavigation(context.Background(), ordinary, nil))
	require.Equal(t, []string{"example.com", "example.com"}, hosts, "an ordinary click is charged as before")
}
