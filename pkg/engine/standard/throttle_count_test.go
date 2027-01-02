package standard

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

const rateLimitBody = "<html><body>Too many requests</body></html>"

func newThrottleCrawler(t *testing.T, onResult func(output.Result)) (*Crawler, func()) {
	t.Helper()
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:     2,
		FieldScope:   "rdn",
		BodyReadSize: math.MaxInt,
		Timeout:      5,
		Retries:      0,
		Concurrency:  2,
		Parallelism:  1,
		RateLimit:    150,
		Strategy:     "breadth-first",
		Silent:       true,
		OnResult:     onResult,
	})
	require.NoError(t, err)
	crawler, err := New(options)
	require.NoError(t, err)
	return crawler, func() {
		_ = crawler.Close()
		_ = options.Close()
	}
}

// stillBackingOff reports whether the host's backoff would hold the next
// request. The first step of the backoff is a second, so a short deadline
// tells a held request from a free one without waiting the second out.
func stillBackingOff(t *testing.T, crawler *Crawler, host string) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	return crawler.ApplyBackoffContext(ctx, host) != nil
}

// A rate limiter answers every page with the same body. The second copy is
// dropped as a duplicate, and it is still a throttle: two throttled pages leave
// the host with two throttles, not one throttle cancelled by a success.
func TestTwoPagesWithTheSameThrottleBodyAreTwoThrottles(t *testing.T) {
	// both pages are held until both requests have arrived, so each one is sent
	// before either throttle is recorded and neither waits out a backoff
	var arrived sync.WaitGroup
	arrived.Add(2)
	release := make(chan struct{})
	go func() {
		arrived.Wait()
		close(release)
	}()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/a">a</a><a href="/b">b</a></body></html>`)
		case "/a", "/b":
			arrived.Done()
			select {
			case <-release:
			case <-time.After(3 * time.Second):
			}
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = fmt.Fprint(w, rateLimitBody)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	var mu sync.Mutex
	throttledResults := 0
	crawler, closeCrawler := newThrottleCrawler(t, func(result output.Result) {
		if result.Response != nil && result.Response.StatusCode == http.StatusTooManyRequests {
			mu.Lock()
			throttledResults++
			mu.Unlock()
		}
	})
	defer closeCrawler()

	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	require.Equal(t, 1, throttledResults, "the page dropped as a duplicate must stay out of the output")
	mu.Unlock()

	parsed, err := url.Parse(srv.URL)
	require.NoError(t, err)
	host := parsed.Hostname()
	require.True(t, stillBackingOff(t, crawler, host), "two throttled pages recorded no throttle")
	// one success takes back one throttle: the host is held still only if both
	// pages were counted
	crawler.RecordSuccess(host)
	require.True(t, stillBackingOff(t, crawler, host), "the page dropped as a duplicate was not counted as a throttle")
	crawler.RecordSuccess(host)
	require.False(t, stillBackingOff(t, crawler, host), "more throttles were recorded than pages throttled")
}

// A throttled page whose body cannot be read is still a throttle, and the read
// error is still reported as the error it is.
func TestAThrottleWhoseBodyCannotBeReadIsAThrottle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hijacker, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, buf, err := hijacker.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// the answer promises more body than it sends, so the read fails
		writeShortThrottle(buf)
	}))
	t.Cleanup(srv.Close)

	var mu sync.Mutex
	var results []output.Result
	crawler, closeCrawler := newThrottleCrawler(t, func(result output.Result) {
		mu.Lock()
		results = append(results, result)
		mu.Unlock()
	})
	defer closeCrawler()

	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	require.Len(t, results, 1)
	require.NotEmpty(t, results[0].Error, "the body read error must still be reported")
	mu.Unlock()

	parsed, err := url.Parse(srv.URL)
	require.NoError(t, err)
	host := parsed.Hostname()
	require.True(t, stillBackingOff(t, crawler, host), "a throttle whose body could not be read was not counted as a throttle")
	crawler.RecordSuccess(host)
	require.False(t, stillBackingOff(t, crawler, host), "one throttled page was counted more than once")
}

// A throttled page dropped after a redirect still records its throttle against
// the host that answered, not the host the crawl requested.
func TestKeepThrottleKeepsFinalHostAfterRedirect(t *testing.T) {
	final := httptest.NewRequest(http.MethodGet, "https://b.example/limit", nil)
	resp := &http.Response{
		StatusCode: http.StatusTooManyRequests,
		Header:     http.Header{"Retry-After": {"5"}},
		Request:    final,
	}
	response := keepThrottle(&navigation.Response{}, resp)
	require.Equal(t, http.StatusTooManyRequests, response.StatusCode)
	require.Empty(t, response.Resp, "the dropped page keeps no response")
	require.Equal(t, "b.example", common.ResponseHost(response, "a.example"))
}

func writeShortThrottle(buf *bufio.ReadWriter) {
	_, _ = fmt.Fprint(buf, "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/html\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n")
	_, _ = fmt.Fprint(buf, rateLimitBody)
	_ = buf.Flush()
}
