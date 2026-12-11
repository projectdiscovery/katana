package crawler

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// A queued link is a request the crawl sends, so it waits for the request
// limits before the browser is asked to navigate. The -mdp slot it reserved
// comes back when the wait ends the action first.
func TestExecuteQueuedActionWaitsForRequestLimits(t *testing.T) {
	errLimited := errors.New("request limit reached")
	var hosts []string
	crawler := &Crawler{options: Options{
		AutomaticFormFill: true,
		MaxDomainPages:    1,
		DomainPages:       &sync.Map{},
		WaitRequest: func(_ context.Context, host string) error {
			hosts = append(hosts, host)
			return errLimited
		},
	}}

	link := queuedLink("https://example.com/a")
	require.True(t, crawler.allowsNavigation(link), "the queue reserves the link's page")

	// a nil page proves the browser is never reached: the wait returns first
	err := crawler.executeQueuedAction(context.Background(), link, nil)
	require.ErrorIs(t, err, errLimited, "the request limit ends the queued link before it navigates")
	require.Equal(t, []string{"example.com"}, hosts, "the queued link is charged the host it requests")

	require.True(t, crawler.allowsNavigation(queuedLink("https://example.com/b")),
		"the page reserved for the refused link is returned, so the host is not closed by it")
}
