package common

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/stretchr/testify/require"
)

// A host that says how long to wait has said it: the crawl's own exponential
// backoff is a guess, and the server's answer is not.
func TestThrottleWaitsTheRetryAfterTheHostAskedFor(t *testing.T) {
	shared := &Shared{hostBackoffs: newTestBackoffCache()}
	shared.RecordThrottle("example.com", http.StatusTooManyRequests, 250*time.Millisecond)

	start := time.Now()
	require.NoError(t, shared.ApplyBackoffContext(context.Background(), "example.com"))
	require.GreaterOrEqual(t, time.Since(start), 250*time.Millisecond,
		"the crawl waited less than the host asked for")
}

// A host that answered has stopped asking the crawl to wait.
func TestSuccessClearsTheWaitTheHostAskedFor(t *testing.T) {
	shared := &Shared{hostBackoffs: newTestBackoffCache()}
	shared.RecordThrottle("example.com", http.StatusTooManyRequests, 5*time.Second)
	shared.RecordSuccess("example.com")

	start := time.Now()
	require.NoError(t, shared.ApplyBackoffContext(context.Background(), "example.com"))
	require.Less(t, time.Since(start), time.Second, "a host that answered is waited on for the backoff only")
}

// A host asking for an hour is asking the crawl to stop, so the wait is capped
// rather than kept.
func TestAWaitPastTheCapIsCapped(t *testing.T) {
	shared := &Shared{hostBackoffs: newTestBackoffCache()}
	shared.RecordThrottle("example.com", http.StatusTooManyRequests, time.Hour)

	until := shared.backoffFor("example.com").notBefore.Load()
	require.NotZero(t, until)
	wait := time.Until(time.Unix(0, until))
	require.LessOrEqual(t, wait, retryAfterCap)
	require.Greater(t, wait, retryAfterCap-time.Minute)
}

// The wait is read from the response the host sent, and a wait past the cap is
// left to the crawl's own backoff.
func TestResponseRetryAfter(t *testing.T) {
	resp := &navigation.Response{Resp: &http.Response{Header: http.Header{"Retry-After": {"3"}}}}
	require.Equal(t, 3*time.Second, ResponseRetryAfter(resp))

	resp = &navigation.Response{Resp: &http.Response{Header: http.Header{"Retry-After": {"3600"}}}}
	require.Zero(t, ResponseRetryAfter(resp), "a wait past the cap is not a pace")

	require.Zero(t, ResponseRetryAfter(nil))
	require.Zero(t, ResponseRetryAfter(&navigation.Response{}))
}
