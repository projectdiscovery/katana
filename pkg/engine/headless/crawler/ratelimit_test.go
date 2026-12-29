package crawler

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A page load waits for the scan's rate limits, which is what the headless
// engine never did.
func TestNavigateWaitsForTheRateLimits(t *testing.T) {
	var hosts []string
	c := &Crawler{options: Options{TakeRateLimits: func(host string) {
		hosts = append(hosts, host)
	}}}

	require.True(t, c.takeRateLimits(context.Background(), "http://example.com/a?b=1"))
	require.Equal(t, []string{"example.com"}, hosts, "the limit is taken for the host the page load goes to")
}

// A crawl that stops while it waits does not load the page.
func TestTakeRateLimitsReportsACancelledCrawl(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	c := &Crawler{options: Options{TakeRateLimits: func(_ string) {
		<-release
	}}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	require.False(t, c.takeRateLimits(ctx, "http://example.com/"), "a stopped crawl takes no token and loads nothing")
}

// A crawl with no limit set loads pages without waiting.
func TestTakeRateLimitsWithoutAHook(t *testing.T) {
	c := &Crawler{options: Options{}}

	start := time.Now()
	require.True(t, c.takeRateLimits(context.Background(), "http://example.com/"))
	require.Less(t, time.Since(start), 100*time.Millisecond)
}

// The port is not part of the host a limit is taken for.
func TestRequestHostDropsThePort(t *testing.T) {
	require.Equal(t, "example.com:8080", requestHost("http://example.com:8080/a"))
	require.Equal(t, "example.com", requestHost("http://example.com/a"))
	require.Equal(t, "not a url", requestHost("not a url"))
}
