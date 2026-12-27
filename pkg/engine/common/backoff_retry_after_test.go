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
	// longer than the crawl's own first backoff, so the wait can only be the
	// one the host asked for
	asked := 3 * time.Second
	// the deadline is set inside RecordThrottle, so the clock starts before it:
	// time spent between the two would count against the host's wait
	start := time.Now()
	shared.RecordThrottle("example.com", http.StatusTooManyRequests, asked)

	require.NoError(t, shared.ApplyBackoffContext(context.Background(), "example.com"))
	waited := time.Since(start)
	require.GreaterOrEqual(t, waited, asked, "the crawl waited less than the host asked for")
	require.Less(t, waited, asked+time.Second, "the crawl waited longer than the host asked for")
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
	require.Greater(t, wait, retryAfterCap-time.Second)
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

// The header a host sends may arrive with any case in its name, and a response
// read through the browser carries lower-case names throughout.
func TestRetryAfterIsReadWhateverTheHeaderCase(t *testing.T) {
	require.Equal(t, 2*time.Second, RetryAfterWait(http.Header{"retry-after": {"2"}}))
	require.Equal(t, 2*time.Second, RetryAfterWait(http.Header{"RETRY-AFTER": {"2"}}))
	require.Equal(t, 2*time.Second, RetryAfterWait(http.Header{"Retry-After": {"2"}}))
	require.Zero(t, RetryAfterWait(http.Header{"Retry-After-After": {"2"}}), "a different header is not a Retry-After")
}

// A host that throttles again while the crawl is already waiting has pushed the
// deadline out: the wait ends at the later deadline, not the one it started with.
func TestAWaitRechecksTheDeadlineBeforeItEnds(t *testing.T) {
	shared := &Shared{hostBackoffs: newTestBackoffCache()}
	shared.RecordThrottle("example.com", http.StatusTooManyRequests, 300*time.Millisecond)
	backoff := shared.backoffFor("example.com")

	done := make(chan time.Time, 1)
	go func() {
		_ = shared.ApplyBackoffContext(context.Background(), "example.com")
		done <- time.Now()
	}()
	time.Sleep(100 * time.Millisecond)
	extended := time.Now()
	// the host throttles again, so its deadline moves to three seconds out
	backoff.notBefore.Store(time.Now().Add(3 * time.Second).UnixNano())

	returned := <-done
	require.GreaterOrEqual(t, returned.Sub(extended), 2500*time.Millisecond,
		"the wait ended at the deadline it started with, before the one the host set after it")
}
