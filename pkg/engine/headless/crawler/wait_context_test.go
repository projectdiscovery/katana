package crawler

import (
	"context"
	"errors"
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
	action := &types.Action{Type: types.ActionTypeFillForm, Input: "https://example.com/f"}

	require.NoError(t, crawler.waitForNavigation(context.Background(), action, nil))
	require.Empty(t, hosts, "a form the crawl is not allowed to fill sends no request")

	crawler.options.AutomaticFormFill = true
	require.NoError(t, crawler.waitForNavigation(context.Background(), action, nil))
	require.Equal(t, []string{"example.com"}, hosts, "a form the crawl fills is a request and is charged")
}

// The return to the state origin is a request to the site, so it is charged a
// navigation like any other. It runs inside the crawl, which means a cancelled
// crawl has to end it rather than sit out the whole delay.
func TestRestoreChargesItsWaitAgainstTheCrawlContext(t *testing.T) {
	var waited context.Context
	stop := errors.New("stop")
	crawler := &Crawler{options: Options{WaitRequest: func(ctx context.Context, _ string) error {
		waited = ctx
		return stop
	}}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	explorer := &interactiveExplorer{crawler: crawler, ctx: ctx, rootURL: "https://example.com/"}
	require.ErrorIs(t, explorer.restore(nil, "", ""), stop)
	require.ErrorIs(t, waited.Err(), context.Canceled,
		"the wait runs on the crawl's context, so cancelling the crawl ends it")
}
