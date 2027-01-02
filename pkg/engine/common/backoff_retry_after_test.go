package common

import (
	"context"
	"net/http"
	"net/url"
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
	until := shared.backoffFor("example.com").notBefore.Load()
	require.NotZero(t, until)

	require.NoError(t, shared.ApplyBackoffContext(context.Background(), "example.com"))
	waited := time.Since(start)
	require.False(t, time.Now().Before(time.Unix(0, until)), "the crawl returned before the host's deadline")
	require.Less(t, waited, asked+2*time.Second, "the crawl waited much longer than the host asked for")
}

// A request that was already in flight when the host throttled can still come
// back 200 after the throttle: at -c 10 against a rate limiter that is the usual
// case. Its answer says nothing about the wait the host asked for, so the next
// request to the host still waits it out.
func TestAnInFlightSuccessKeepsTheWaitTheHostAskedFor(t *testing.T) {
	shared := &Shared{hostBackoffs: newTestBackoffCache()}
	shared.RecordThrottle("example.com", http.StatusTooManyRequests, 5*time.Second)
	shared.RecordSuccess("example.com")

	b := shared.backoffFor("example.com")
	require.EqualValues(t, 0, b.consecutive.Load())
	until := b.notBefore.Load()
	require.NotZero(t, until, "a success from a request sent before the throttle cut the host's wait")
	require.Greater(t, time.Until(time.Unix(0, until)), 4*time.Second)
}

// The crawl's own backoff still applies when the host asked for less.
func TestThrottleWaitsAtLeastTheCrawlBackoff(t *testing.T) {
	shared := &Shared{hostBackoffs: newTestBackoffCache()}
	shared.RecordThrottle("example.com", http.StatusTooManyRequests, 50*time.Millisecond)

	start := time.Now()
	require.NoError(t, shared.ApplyBackoffContext(context.Background(), "example.com"))
	waited := time.Since(start)
	require.GreaterOrEqual(t, waited, backoffBase, "a short Retry-After replaced the crawl backoff")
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
// capped, not dropped.
func TestResponseRetryAfter(t *testing.T) {
	resp := &navigation.Response{Resp: &http.Response{Header: http.Header{"Retry-After": {"3"}}}}
	require.Equal(t, 3*time.Second, ResponseRetryAfter(resp))

	// a browser response keeps the header name as the browser reported it
	resp = &navigation.Response{Resp: &http.Response{Header: http.Header{"retry-after": {"4"}}}}
	require.Equal(t, 4*time.Second, ResponseRetryAfter(resp))

	resp = &navigation.Response{Resp: &http.Response{Header: http.Header{"Retry-After": {"3600"}}}}
	require.Equal(t, retryAfterCap, ResponseRetryAfter(resp), "a wait past the cap is capped")
	resp = &navigation.Response{Resp: &http.Response{Header: http.Header{"Retry-After": {"60"}}}}
	require.Equal(t, retryAfterCap, ResponseRetryAfter(resp), "a wait past the cap is capped")

	require.Zero(t, ResponseRetryAfter(nil))
	require.Zero(t, ResponseRetryAfter(&navigation.Response{}))
}

// A throttled page the content filters dropped, or whose body could not be
// read, reaches the crawl with its status and flattened headers and no Resp.
// The wait it asked for is still read.
func TestResponseRetryAfterOfAPageWithoutResp(t *testing.T) {
	resp := &navigation.Response{StatusCode: http.StatusTooManyRequests, Headers: map[string]string{"Retry-After": "5"}}
	require.Equal(t, 5*time.Second, ResponseRetryAfter(resp))

	resp = &navigation.Response{StatusCode: http.StatusServiceUnavailable, Headers: map[string]string{"retry-after": "6"}}
	require.Equal(t, 6*time.Second, ResponseRetryAfter(resp), "the header name may come in any case")

	resp = &navigation.Response{StatusCode: http.StatusTooManyRequests, Headers: map[string]string{"Retry-After": "3600"}}
	require.Equal(t, retryAfterCap, ResponseRetryAfter(resp), "a wait past the cap is capped")

	resp = &navigation.Response{StatusCode: http.StatusTooManyRequests, Headers: map[string]string{"Retry-After": "5;6"}}
	require.Equal(t, 5*time.Second, ResponseRetryAfter(resp), "a repeated header keeps the first wait")
	repeated := &navigation.Response{Resp: &http.Response{Header: http.Header{"Retry-After": {"5", "6"}}}}
	require.Equal(t, ResponseRetryAfter(repeated), ResponseRetryAfter(resp), "both paths read the same first value")

	resp = &navigation.Response{StatusCode: http.StatusTooManyRequests, Headers: map[string]string{"Content-Type": "text/html"}}
	require.Zero(t, ResponseRetryAfter(resp), "no Retry-After asks for no wait")

	// the response the client returned is what is read when there is one
	resp = &navigation.Response{
		Resp:    &http.Response{Header: http.Header{"Retry-After": {"2"}}},
		Headers: map[string]string{"Retry-After": "9"},
	}
	require.Equal(t, 2*time.Second, ResponseRetryAfter(resp))
}

// The header a host sends may arrive with any case in its name, and a response
// read through the browser carries lower-case names throughout.
func TestRetryAfterIsReadWhateverTheHeaderCase(t *testing.T) {
	require.Equal(t, 2*time.Second, RetryAfterWait(http.Header{"retry-after": {"2"}}))
	require.Equal(t, 2*time.Second, RetryAfterWait(http.Header{"RETRY-AFTER": {"2"}}))
	require.Equal(t, 2*time.Second, RetryAfterWait(http.Header{"Retry-After": {"2"}}))
	require.Zero(t, RetryAfterWait(http.Header{"Retry-After-After": {"2"}}), "a different header is not a Retry-After")
	require.Equal(t, retryAfterCap, RetryAfterWait(http.Header{"retry-after": {"3600"}}), "a lower-case wait past the cap is capped")

	// the retry policy and backoff read the header the same way
	lower := http.Header{"retry-after": {"7"}}
	require.Equal(t, 7*time.Second, retryAfterBackoff(time.Second, 30*time.Second, 0, &http.Response{Header: lower}))
	resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"retry-after": {"3600"}}}
	retry, policyErr := transientRetryPolicy(false)(context.Background(), resp, nil)
	require.NoError(t, policyErr)
	require.False(t, retry, "a lower-case Retry-After past the cap stops the retry")
}

// A response from a known file updates the host's pacing like any other:
// a throttle records the wait, and a later success lowers the throttle count
// while keeping the wait the host asked for.
func TestKnownFileObserverRecordsThrottleAndRecovery(t *testing.T) {
	shared := &Shared{hostBackoffs: newTestBackoffCache()}
	requestURL, err := url.Parse("https://known.example/robots.txt")
	require.NoError(t, err)
	response := func(status int, header http.Header) *http.Response {
		return &http.Response{
			StatusCode: status,
			Header:     header,
			Request:    &http.Request{URL: requestURL},
		}
	}

	shared.observeKnownFileResponse(response(http.StatusTooManyRequests, http.Header{"retry-after": {"5"}}))
	b := shared.backoffFor("known.example")
	require.EqualValues(t, 1, b.consecutive.Load())
	require.Greater(t, time.Until(time.Unix(0, b.notBefore.Load())), 4*time.Second,
		"the lowercase Retry-After of the throttled known file was not recorded")

	shared.observeKnownFileResponse(response(http.StatusOK, nil))
	require.EqualValues(t, 0, b.consecutive.Load(), "a later known-file success must lower the backoff")
	require.NotZero(t, b.notBefore.Load(), "a later known-file success must keep the wait the host asked for")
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
