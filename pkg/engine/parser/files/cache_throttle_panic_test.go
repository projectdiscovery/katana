package files

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func TestBodyCacheThrottledSeedDoesNotPoisonUnthrottledWaiter(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		_, _ = fmt.Fprint(w, "User-agent: *\nDisallow: /ok\n")
	}))
	t.Cleanup(srv.Close)

	cache := newBodyCache()
	target := srv.URL + "/robots.txt"
	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)

	// Throttled seed arrives first while holding a context that is already past the throttle limit.
	throttledCtx := withThrottleRun(context.Background())
	noteThrottle(throttledCtx, http.StatusTooManyRequests)
	noteThrottle(throttledCtx, http.StatusTooManyRequests)

	// Even when a leader returned errKnownFilesThrottled while its context was still live,
	// an unthrottled waiter must not receive that per-seed skip error.
	done := make(chan struct{})
	close(done)
	cache.inflight[target] = &inflightFetch{done: done, err: errKnownFilesThrottled}

	file, err := cache.fetch(context.Background(), client, &requestHooks{}, &requestLimit{}, target, maxRobotsSize)
	require.NoError(t, err)
	require.NotNil(t, file)

	// A throttled seed fails fast instead of waiting on another seed's fetch.
	other := srv.URL + "/other"
	cache.inflight[other] = &inflightFetch{done: make(chan struct{})}
	waitCtx, cancel := context.WithTimeout(throttledCtx, time.Second)
	defer cancel()
	_, throttledErr := cache.fetch(waitCtx, client, &requestHooks{}, &requestLimit{}, other, maxRobotsSize)
	require.ErrorIs(t, throttledErr, errKnownFilesThrottled)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, requests)
}

func TestBodyCacheWaiterDoesNotDeadlockWhenLeaderPanics(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "User-agent: *\n")
	}))
	t.Cleanup(srv.Close)

	cache := newBodyCache()
	waiterJoined := make(chan struct{})
	var joinOnce sync.Once
	cache.onWait = func() {
		joinOnce.Do(func() { close(waiterJoined) })
	}
	target := srv.URL + "/robots.txt"
	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)

	entered := make(chan struct{})
	release := make(chan struct{})
	panicHooks := &requestHooks{
		decorate: func(_ *retryablehttp.Request) {
			close(entered)
			<-release
			panic("boom")
		},
	}

	leaderDone := make(chan struct{})
	go func() {
		defer func() {
			_ = recover()
			close(leaderDone)
		}()
		_, _ = cache.fetch(context.Background(), client, panicHooks, &requestLimit{}, target, maxRobotsSize)
	}()

	<-entered
	waiterCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	waiterRes := make(chan error, 1)
	go func() {
		_, err := cache.fetch(waiterCtx, client, &requestHooks{}, &requestLimit{}, target, maxRobotsSize)
		waiterRes <- err
	}()
	// Wait until the waiter observes the leader's inflight slot before panicking.
	select {
	case <-waiterJoined:
	case <-time.After(2 * time.Second):
		t.Fatal("waiter did not join leader inflight slot")
	}
	close(release)
	<-leaderDone

	err := <-waiterRes
	require.NoError(t, err, "waiter should retry cleanly instead of deadlocking until timeout")
}
