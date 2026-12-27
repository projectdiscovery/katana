package common

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// countServer answers every request with code and counts what it received.
func countServer(t *testing.T, code int, retryAfter string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var seen atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(code)
	}))
	t.Cleanup(server.Close)
	return server, &seen
}

// doMethod sends one request of the given method through the crawl's client,
// with the method recorded in the context the way the engines record it.
func doMethod(t *testing.T, retries int, method, url string, body []byte) (*http.Response, error) {
	t.Helper()
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Retries: retries, Timeout: 10}, nil, nil)
	require.NoError(t, err)
	ctx := WithRequestMethod(context.Background(), method)
	req, err := retryablehttp.NewRequestWithContext(ctx, method, url, body)
	require.NoError(t, err)
	return client.Do(req)
}

// A form submission the server answered with a transient status has been
// received. Sending it again submits the form a second time.
func TestPostIsNotReplayedOnATransientStatus(t *testing.T) {
	server, seen := countServer(t, http.StatusServiceUnavailable, "")

	resp, err := doMethod(t, 2, http.MethodPost, server.URL, []byte("user=a&pass=b"))
	require.NoError(t, err)
	require.NotNil(t, resp)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, "the status the server gave must reach the caller")
	require.EqualValues(t, 1, seen.Load(), "a submitted form must be sent once")
}

// The same for a throttle: the server read the submission before it said 429.
func TestPostIsNotReplayedOnAThrottle(t *testing.T) {
	server, seen := countServer(t, http.StatusTooManyRequests, "0")

	resp, err := doMethod(t, 3, http.MethodPost, server.URL, []byte("action=delete&id=7"))
	require.NoError(t, err)
	require.NotNil(t, resp)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	require.EqualValues(t, 1, seen.Load(), "a throttled submission must not be sent again")
}

// A PATCH changes part of a resource: repeating it is not the same request.
func TestPatchIsNotReplayedOnATransientStatus(t *testing.T) {
	server, seen := countServer(t, http.StatusBadGateway, "")

	resp, err := doMethod(t, 2, http.MethodPatch, server.URL, []byte(`{"name":"x"}`))
	require.NoError(t, err)
	require.NotNil(t, resp)
	defer func() { _ = resp.Body.Close() }()
	require.EqualValues(t, 1, seen.Load())
}

// A GET is the same request however often it is sent, so a transient status is
// still retried.
func TestGetIsStillReplayedOnATransientStatus(t *testing.T) {
	server, seen := countServer(t, http.StatusServiceUnavailable, "")

	resp, err := doMethod(t, 1, http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	require.NotNil(t, resp)
	defer func() { _ = resp.Body.Close() }()
	require.EqualValues(t, 2, seen.Load(), "one attempt plus one retry")
}

// PUT and DELETE are idempotent: sending them again is the same request.
func TestIdempotentMethodsAreReplayed(t *testing.T) {
	for _, method := range []string{http.MethodPut, http.MethodDelete, http.MethodHead, http.MethodOptions} {
		t.Run(method, func(t *testing.T) {
			server, seen := countServer(t, http.StatusServiceUnavailable, "")
			resp, err := doMethod(t, 1, method, server.URL, nil)
			require.NoError(t, err)
			if resp != nil {
				_ = resp.Body.Close()
			}
			require.EqualValues(t, 2, seen.Load(), "%s is idempotent and is retried", method)
		})
	}
}

// A connection the server closed without answering may or may not have carried
// out the request, so a submission is not sent again on it.
func TestPostIsNotReplayedWhenTheServerClosesWithoutAnAnswer(t *testing.T) {
	var seen atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		hijacker, ok := w.(http.Hijacker)
		require.True(t, ok)
		conn, _, err := hijacker.Hijack()
		require.NoError(t, err)
		_ = conn.Close()
	}))
	defer server.Close()

	_, err := doMethod(t, 2, http.MethodPost, server.URL, []byte("user=a&pass=b"))
	require.Error(t, err, "a closed connection is an error the crawl reports")
	require.EqualValues(t, 1, seen.Load(), "a submission is not repeated on a maybe")
}

// A redirect proves the original request reached the server, so a failure on
// the redirect hop must not send the submission to the original URL again.
func TestPostIsNotReplayedWhenARedirectHopFails(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedAddr := closed.Addr().String()
	require.NoError(t, closed.Close())

	var seen atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		http.Redirect(w, r, "http://"+closedAddr+"/target", http.StatusTemporaryRedirect)
	}))
	defer server.Close()

	_, err = doMethod(t, 2, http.MethodPost, server.URL, []byte("user=a&pass=b"))
	require.Error(t, err, "the failed redirect hop is reported")
	require.EqualValues(t, 1, seen.Load(), "a sent submission was replayed after its redirect hop failed")
}

// A submission that never left the client is safe to send again.
func TestPostIsRetriedWhenTheDialFails(t *testing.T) {
	ctx := WithRequestMethod(context.Background(), http.MethodPost)
	policy := transientRetryPolicy(false)
	dialErr := &url.Error{Op: http.MethodPost, URL: "http://example.test", Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}}

	retry, policyErr := policy(ctx, nil, dialErr)
	require.NoError(t, policyErr)
	require.True(t, retry, "a submission whose connection was never made is sent again")

	markRequestRedirected(ctx)
	retry, policyErr = policy(ctx, nil, dialErr)
	require.NoError(t, policyErr)
	require.False(t, retry, "a submission whose redirect hop failed was already sent")
}

// The decision itself: an error before the request could be sent is safe to
// retry, anything after it is not.
func TestRequestNotSent(t *testing.T) {
	require.True(t, requestNotSent(&net.OpError{Op: "dial", Err: errors.New("connection refused")}))
	require.True(t, requestNotSent(&net.DNSError{Err: "no such host", Name: "x.example"}))
	require.True(t, requestNotSent(tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}))
	require.True(t, requestNotSent(x509.UnknownAuthorityError{}))
	require.True(t, requestNotSent(syscall.ECONNREFUSED))
	require.True(t, requestNotSent(&net.OpError{Op: "proxyconnect", Err: errors.New("refused")}))

	require.False(t, requestNotSent(nil))
	require.False(t, requestNotSent(errors.New("connection reset by peer")))
	require.False(t, requestNotSent(&net.OpError{Op: "read", Err: errors.New("connection reset by peer")}))
	require.False(t, requestNotSent(&net.OpError{Op: "write", Err: errors.New("broken pipe")}))
	require.False(t, requestNotSent(context.DeadlineExceeded))
}

// The method set the policy relies on.
func TestIdempotentMethod(t *testing.T) {
	for _, method := range []string{"", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace, http.MethodPut, http.MethodDelete, "get", "Put"} {
		require.True(t, idempotentMethod(method), "%q is idempotent", method)
	}
	for _, method := range []string{http.MethodPost, http.MethodPatch, "post"} {
		require.False(t, idempotentMethod(method), "%q is not idempotent", method)
	}
}
