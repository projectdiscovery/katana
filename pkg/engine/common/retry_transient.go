package common

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/retryablehttp-go"
)

// retryAfterCap bounds how long a Retry-After can hold a request or pace a
// host. A server that asks for minutes is asking the crawl to stop, so a retry
// stops past the cap and the host pacing waits the capped value.
const (
	retryAfterCap        = 30 * time.Second
	maxRetryAfterSeconds = int64(math.MaxInt64 / time.Second)
)

// idempotentMethod reports whether a request may be sent again after the
// server may already have received it. A GET, HEAD, OPTIONS, TRACE, PUT or
// DELETE repeated is the same request; a POST or a PATCH repeated is a second
// one, and for a form it is a second submission: a sign-up, a payment, a
// delete, whatever the form did the first time.
func idempotentMethod(method string) bool {
	switch strings.ToUpper(method) {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace, http.MethodPut, http.MethodDelete:
		return true
	}
	return false
}

// retryRequestState is the method of the request a retry decision is about, and
// whether a redirect hop was attempted after the original request was sent.
type retryRequestState struct {
	method     string
	redirected atomic.Bool
}

// requestMethodKey carries the state of the request a retry decision is about.
// retryablehttp hands the policy the context and the response, and a transport
// error arrives without a request, so the method travels in the context.
type requestMethodKey struct{}

// WithRequestMethod records the method of a request in its context, for the
// retry policy that decides whether it may be sent again.
func WithRequestMethod(ctx context.Context, method string) context.Context {
	if method == "" {
		return ctx
	}
	return context.WithValue(ctx, requestMethodKey{}, &retryRequestState{method: strings.ToUpper(method)})
}

// requestMethod returns the method recorded by WithRequestMethod.
func requestMethod(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	state, _ := ctx.Value(requestMethodKey{}).(*retryRequestState)
	if state == nil {
		return ""
	}
	return state.method
}

// markRequestRedirected records that a redirect hop is about to be sent for
// the request in ctx, so a failure before that hop could have been sent is not
// taken for a failure of the original request.
func markRequestRedirected(ctx context.Context) {
	if ctx == nil {
		return
	}
	state, _ := ctx.Value(requestMethodKey{}).(*retryRequestState)
	if state != nil {
		state.redirected.Store(true)
	}
}

func requestRedirected(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	state, _ := ctx.Value(requestMethodKey{}).(*retryRequestState)
	return state != nil && state.redirected.Load()
}

// dialError marks an error returned by the crawl's dialer. The dialer wraps
// what it gets without keeping the *net.OpError, so a failed dial or handshake
// can only be told from a failure after the request was sent by this mark.
type dialError struct{ err error }

func (e *dialError) Error() string { return e.err.Error() }
func (e *dialError) Unwrap() error { return e.err }

// markDialError marks err as a failure to connect.
func markDialError(err error) error {
	if err == nil {
		return nil
	}
	return &dialError{err: err}
}

// requestNotSent reports whether an error happened before the request could
// have reached the server: the connection was never made, the name did not
// resolve, or the handshake failed. Anything else, a reset, an end of file, a
// timeout, says nothing about whether the server acted on the request, and a
// request with a body is not repeated on a maybe.
func requestNotSent(err error) bool {
	if err == nil {
		return false
	}
	var dialErr *dialError
	if errors.As(err, &dialErr) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		switch opErr.Op {
		case "dial", "proxyconnect":
			return true
		}
	}
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return true
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return true
	}
	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		return true
	}
	var certificateInvalid x509.CertificateInvalidError
	if errors.As(err, &certificateInvalid) {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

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
		method := requestMethod(ctx)
		if method == "" && resp != nil && resp.Request != nil {
			method = resp.Request.Method
		}
		retry, policyErr := retryablehttp.HostSprayRetryPolicy()(ctx, resp, err)
		if policyErr != nil {
			return retry, policyErr
		}
		// A request that may have reached the server is sent again only when
		// sending it again is the same request, whether the retry would come
		// from the transport error or from the status. For a form, a retry is a
		// second submission.
		if !idempotentMethod(method) && (!requestNotSent(err) || requestRedirected(ctx)) {
			return false, nil
		}
		if retry || resp == nil {
			return retry, policyErr
		}
		if !transientStatus(resp.StatusCode) {
			return false, nil
		}
		if budgeted && resp.Request != nil && resp.Request.Response != nil {
			return false, nil
		}
		if delay, ok := parseRetryAfter(retryAfterHeader(resp.Header), time.Now()); ok && delay > retryAfterCap {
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
		if delay, ok := parseRetryAfter(retryAfterHeader(resp.Header), time.Now()); ok && delay <= retryAfterCap {
			return delay
		}
	}
	return retryablehttp.DefaultBackoff()(min, max, attemptNum, resp)
}

// ResponseRetryAfter returns the wait a throttled response asked for, capped at
// retryAfterCap. A throttled page the content filters dropped, or whose body
// could not be read, carries no Resp, only its flattened headers, and the wait
// is read from those.
func ResponseRetryAfter(resp *navigation.Response) time.Duration {
	if resp == nil {
		return 0
	}
	if resp.Resp != nil {
		return RetryAfterWait(resp.Resp.Header)
	}
	for name, value := range resp.Headers {
		if strings.EqualFold(name, "Retry-After") {
			// FlattenHeaders joins repeated values with a semicolon, and the
			// first value is the one the response's own header map yields.
			first, _, _ := strings.Cut(value, ";")
			return RetryAfterWait(http.Header{"Retry-After": {first}})
		}
	}
	return 0
}

// RetryAfterWait returns the wait a response's Retry-After asks for, or zero
// when the header is absent or unreadable. A wait past retryAfterCap is capped:
// the host still asked the crawl to slow down, for at least that long.
func RetryAfterWait(header http.Header) time.Duration {
	if header == nil {
		return 0
	}
	delay, ok := parseRetryAfter(retryAfterHeader(header), time.Now())
	if !ok {
		return 0
	}
	if delay > retryAfterCap {
		return retryAfterCap
	}
	return delay
}

// retryAfterHeader returns the Retry-After value whatever case the header map
// holds it in. A response read through the browser carries lower-case header
// names, and Header.Get canonicalizes the key it looks for, so it finds none of
// them.
func retryAfterHeader(header http.Header) string {
	if value := header.Get("Retry-After"); value != "" {
		return value
	}
	for name, values := range header {
		if strings.EqualFold(name, "Retry-After") && len(values) > 0 {
			return values[0]
		}
	}
	return ""
}
