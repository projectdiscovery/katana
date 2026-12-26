package common

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
)

// retryAfterCap bounds how long a Retry-After can hold a request. A server that
// asks for minutes is asking the crawl to stop, which is not a retry: past the
// cap the request fails with the reason instead of waiting.
const (
	retryAfterCap        = 30 * time.Second
	maxRetryAfterSeconds = int64(math.MaxInt64 / time.Second)
)

// transientStatus reports whether a status is one a server sends when it is
// briefly unable to answer. 500 is deliberately not in the set: it is often the
// site's real answer for that URL, and retrying it multiplies the load on a
// target that is already broken.
func transientStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	}
	return false
}

// parseRetryAfter reads a Retry-After header, in seconds or as an HTTP date,
// as the delay from now. ok is false when the header is absent or unreadable.
func parseRetryAfter(value string, now time.Time) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds < 0 {
			return 0, false
		}
		if seconds > maxRetryAfterSeconds {
			return time.Duration(math.MaxInt64), true
		}
		return time.Duration(seconds) * time.Second, true
	} else if errors.Is(err, strconv.ErrRange) && isASCIIDigits(value) {
		return time.Duration(math.MaxInt64), true
	}
	if at, err := http.ParseTime(value); err == nil {
		delay := at.Sub(now)
		if delay < 0 {
			delay = 0
		}
		return delay, true
	}
	return 0, false
}

func isASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// transientRetryPolicy retries a transient status while -retry allows it, and
// every recoverable transport error the client's own policy retries. A
// Retry-After past the cap stops the retry and fails the request with the
// reason rather than stalling the crawl on it. When budgeted is true, a
// transient status returned after following a redirect is not retried:
// retryablehttp replays the original URL, which would re-enter CheckRedirect
// after the page budget is spent and return the 3xx response instead of the
// transient status.
func transientRetryPolicy(budgeted bool) retryablehttp.CheckRetry {
	return func(ctx context.Context, resp *http.Response, err error) (bool, error) {
		retry, policyErr := retryablehttp.HostSprayRetryPolicy()(ctx, resp, err)
		if retry || policyErr != nil || resp == nil {
			return retry, policyErr
		}
		if !transientStatus(resp.StatusCode) {
			return false, nil
		}
		if budgeted && resp.Request != nil && resp.Request.Response != nil {
			return false, nil
		}
		if delay, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok && delay > retryAfterCap {
			// the server is asking the crawl to stop for longer than a retry may
			// wait: report the response as it came instead of stalling on it
			return false, nil
		}
		return true, nil
	}
}

// retryExhaustedHandler returns the last response the server sent once the
// retries are used up. The client drops it by default and returns an error, so
// a URL that kept answering 429 or 503 vanished from the output with no status;
// the crawl reports it with the status it got. A failure that never produced a
// response is returned as the error it is.
func retryExhaustedHandler(resp *http.Response, err error, numTries int) (*http.Response, error) {
	if resp != nil {
		return resp, nil
	}
	return nil, err
}

// retryAfterBackoff waits what the server asked for when it sent a readable
// Retry-After, and the client's own exponential backoff otherwise.
func retryAfterBackoff(min, max time.Duration, attemptNum int, resp *http.Response) time.Duration {
	if resp != nil {
		if delay, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok && delay <= retryAfterCap {
			return delay
		}
	}
	return retryablehttp.DefaultBackoff()(min, max, attemptNum, resp)
}
