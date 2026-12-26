package common

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A status a server sends while it is briefly unable to answer is retried, a
// status that is the site's own answer for the URL is not.
func TestTransientStatus(t *testing.T) {
	for _, code := range []int{http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
		require.True(t, transientStatus(code), "%d is transient", code)
	}
	for _, code := range []int{http.StatusOK, http.StatusNotFound, http.StatusInternalServerError, http.StatusForbidden} {
		require.False(t, transientStatus(code), "%d is not transient", code)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

	delay, ok := parseRetryAfter("7", now)
	require.True(t, ok)
	require.Equal(t, 7*time.Second, delay)

	delay, ok = parseRetryAfter(" 2 ", now)
	require.True(t, ok)
	require.Equal(t, 2*time.Second, delay)

	delay, ok = parseRetryAfter(now.Add(90*time.Second).Format(http.TimeFormat), now)
	require.True(t, ok)
	require.Equal(t, 90*time.Second, delay)

	_, ok = parseRetryAfter(now.Add(-time.Hour).Format(http.TimeFormat), now)
	require.True(t, ok, "a date in the past is a zero wait, not a missing header")

	_, ok = parseRetryAfter("", now)
	require.False(t, ok)
	_, ok = parseRetryAfter("-1", now)
	require.False(t, ok)
	_, ok = parseRetryAfter("-99999999999999999999", now)
	require.False(t, ok)
	_, ok = parseRetryAfter("1oops", now)
	require.False(t, ok)
	_, ok = parseRetryAfter("99999999999999999999oops", now)
	require.False(t, ok)
	_, ok = parseRetryAfter("soon", now)
	require.False(t, ok)

	for _, huge := range []string{"10000000000", "18446744074", "1700000000000", "99999999999999999999"} {
		delay, ok = parseRetryAfter(huge, now)
		require.True(t, ok, "Retry-After %q must parse as saturated delay", huge)
		require.Equal(t, time.Duration(math.MaxInt64), delay, "Retry-After %q must saturate instead of overflowing", huge)
		require.Greater(t, delay, retryAfterCap)

		resp := &http.Response{
			StatusCode: http.StatusTooManyRequests,
			Header:     http.Header{"Retry-After": {huge}},
		}
		retry, err := transientRetryPolicy(false)(context.Background(), resp, nil)
		require.NoError(t, err)
		require.False(t, retry, "Retry-After %q past cap must stop retries", huge)
	}
}

// transientServer answers with code once, then with a page, and counts the
// requests it saw.
func transientServer(t *testing.T, code int, retryAfter string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var seen atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen.Add(1) == 1 {
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(code)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<html><body>ok</body></html>"))
	}))
	t.Cleanup(server.Close)
	return server, &seen
}

func doRequest(t *testing.T, retries int, url string) (*http.Response, error) {
	t.Helper()
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Retries: retries, Timeout: 10}, nil, nil, nil)
	require.NoError(t, err)
	req, err := retryablehttp.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	return client.Do(req)
}

// -retry has to cover a throttled request, not only a refused connection: the
// server answers 429 once and the crawl still gets the page.
func TestBuildHttpClient_RetriesThrottledRequest(t *testing.T) {
	server, seen := transientServer(t, http.StatusTooManyRequests, "0")

	resp, err := doRequest(t, 2, server.URL)
	require.NoError(t, err)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "the retried request must reach the page")
	require.EqualValues(t, 2, seen.Load(), "the throttled request must be sent again")
}

func TestBuildHttpClient_RetriesServiceUnavailable(t *testing.T) {
	server, seen := transientServer(t, http.StatusServiceUnavailable, "")

	resp, err := doRequest(t, 1, server.URL)
	require.NoError(t, err)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.EqualValues(t, 2, seen.Load())
}

// A 500 is often the site's real answer for the URL, so it is reported as it
// comes instead of being retried.
func TestBuildHttpClient_DoesNotRetryServerError(t *testing.T) {
	server, seen := transientServer(t, http.StatusInternalServerError, "")

	resp, err := doRequest(t, 3, server.URL)
	require.NoError(t, err)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.NotNil(t, resp)
	require.Equal(t, http.StatusInternalServerError, resp.StatusCode)
	require.EqualValues(t, 1, seen.Load(), "a 500 must not be retried")
}

// -retry bounds the retries, whatever the status, and the last response the
// server sent is what comes back: the URL keeps its status in the output.
func TestBuildHttpClient_StopsAtRetryLimit(t *testing.T) {
	var seen atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	resp, err := doRequest(t, 2, server.URL)
	require.NoError(t, err, "the last response is reported, not an error")
	require.NotNil(t, resp)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "the status the server gave must reach the caller")
	require.EqualValues(t, 3, seen.Load(), "one attempt plus -retry retries")
}

// A Retry-After past the cap is a server asking the crawl to stop, not to retry
// in an hour: the response is reported as it came, without waiting.
func TestBuildHttpClient_RetryAfterPastCapReportsResponse(t *testing.T) {
	server, seen := transientServer(t, http.StatusTooManyRequests, "3600")

	start := time.Now()
	resp, err := doRequest(t, 3, server.URL)
	require.NoError(t, err)
	require.NotNil(t, resp)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	require.EqualValues(t, 1, seen.Load(), "no retry is attempted past the cap")
	require.Less(t, time.Since(start), 5*time.Second, "the cap must not stall the crawl")
}

// The wait between attempts is the Retry-After the server asked for, measured
// at the server rather than trusted from the option: the client's own default
// wait is one second, so a two second Retry-After tells the two apart.
func TestBuildHttpClient_WaitsTheRetryAfter(t *testing.T) {
	var mu sync.Mutex
	var times []time.Time
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		times = append(times, time.Now())
		attempt := len(times)
		mu.Unlock()
		if attempt == 1 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	resp, err := doRequest(t, 2, server.URL)
	require.NoError(t, err)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Equal(t, http.StatusOK, resp.StatusCode)

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, times, 2)
	gap := times[1].Sub(times[0])
	require.GreaterOrEqual(t, gap, 1900*time.Millisecond, "the retry must wait the Retry-After the server sent, got %s", gap)
	require.Less(t, gap, 5*time.Second, "the retry must not wait longer than the Retry-After, got %s", gap)
}

// When a page budget is active and a followed redirect lands on a 429, retrying
// would replay the original URL into CheckRedirect after the budget is spent,
// turning the 429 into a 302 via ErrUseLastResponse. Preserve the 429 instead.
func TestBuildHttpClient_Preserves429AfterBudgetedRedirect(t *testing.T) {
	var startHits, targetHits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			startHits.Add(1)
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/target":
			targetHits.Add(1)
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	// Budget of 2 total pages: 1 already spent on /start, 1 left for the redirect hop.
	var remaining atomic.Int32
	remaining.Store(1)
	client, _, err := BuildHttpClient(dialer, &types.Options{Retries: 1, Timeout: 10}, nil, func() bool {
		return remaining.Add(-1) >= 0
	}, nil)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest(http.MethodGet, server.URL+"/start", nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "must preserve 429 instead of returning 302 on retry")
	require.EqualValues(t, 1, startHits.Load(), "must not replay /start after budget is exhausted")
	require.EqualValues(t, 1, targetHits.Load())
}
