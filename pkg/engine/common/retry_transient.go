package common

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
)

// retryAfterCap bounds how long a Retry-After can hold a request. A server that
// asks for minutes is asking the crawl to stop, which is not a retry: past the
// cap the request fails with the reason instead of waiting.
const retryAfterCap = 30 * time.Second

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
	if seconds, err := strconv.Atoi(value); err == nil {
		if seconds < 0 {
			return 0, false
		}
		return time.Duration(seconds) * time.Second, true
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

// transientRetryPolicy retries a transient status while -retry allows it, and
// every recoverable transport error the client's own policy retries. A
// Retry-After past the cap stops the retry and fails the request with the
// reason rather than stalling the crawl on it.
func transientRetryPolicy(ctx context.Context, resp *http.Response, err error) (bool, error) {
	retry, policyErr := retryablehttp.HostSprayRetryPolicy()(ctx, resp, err)
	if retry || policyErr != nil || resp == nil {
		return retry, policyErr
	}
	if !transientStatus(resp.StatusCode) {
		return false, nil
	}
	if delay, ok := parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()); ok && delay > retryAfterCap {
		return false, fmt.Errorf("%s answered %d and asked to wait %s, more than the %s retry cap", resp.Request.URL, resp.StatusCode, delay, retryAfterCap)
	}
	return true, nil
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
