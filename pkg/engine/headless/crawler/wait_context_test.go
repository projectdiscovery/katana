package crawler

import (
	"context"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// A form is queued as a fill whether or not the crawl is allowed to fill it,
// and processForm returns without touching the page when it is not. Charging
// that action would spend the delay and a limiter token on a request that is
// never made, so the gate has to know which fills actually run.
func TestWaitForNavigationSkipsFormFillWhenAutomaticFormFillIsOff(t *testing.T) {
	var hosts []string
	crawler := &Crawler{options: Options{WaitRequest: func(_ context.Context, host string) error {
		hosts = append(hosts, host)
		return nil
	}}}
	action := &types.Action{
		Type: types.ActionTypeFillForm,
		Form: &types.HTMLForm{
			Action:   "https://example.com/f",
			Elements: []*types.HTMLElement{{TagName: "INPUT", Type: "submit", XPath: "//form/input[@type=submit]"}},
		},
	}

	require.NoError(t, crawler.waitForNavigation(context.Background(), action, nil))
	require.Empty(t, hosts, "a form the crawl is not allowed to fill sends no request")

	crawler.options.AutomaticFormFill = true
	require.NoError(t, crawler.waitForNavigation(context.Background(), action, nil))
	require.Equal(t, []string{"example.com"}, hosts, "a form the crawl fills is a request and is charged")
}
