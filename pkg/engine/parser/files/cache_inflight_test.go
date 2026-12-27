package files

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A seed list is many URLs on one origin, and they ask for the same robots.txt
// at the same time. One request serves them all: the seeds that arrive while a
// fetch runs wait for it instead of asking the host again.
func TestOneFetchServesTheSeedsThatAskAtTheSameTime(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		<-release
		_, _ = fmt.Fprint(w, "User-agent: *\nDisallow:\n")
	}))
	t.Cleanup(srv.Close)

	cache := newBodyCache()
	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	hooks := &requestHooks{}
	limit := &requestLimit{}

	const seeds = 8
	var wg sync.WaitGroup
	bodies := make([]string, seeds)
	errs := make([]error, seeds)
	for i := 0; i < seeds; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			file, err := cache.fetch(context.Background(), client, hooks, limit, srv.URL+"/robots.txt", 1<<20)
			errs[i] = err
			if file != nil {
				bodies[i] = string(file.body)
			}
		}(i)
	}
	// let every seed reach the cache before the one fetch is allowed to finish
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()

	for i := range errs {
		require.NoError(t, errs[i])
		require.Equal(t, "User-agent: *\nDisallow:\n", bodies[i])
	}
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, requests, "the seeds asked the host for the same file more than once")
}

// A body cut at the read limit is not the file, so it is not kept: a later seed
// that asks for more of it would be served the short one.
func TestATruncatedKnownFileIsNotKept(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		_, _ = fmt.Fprint(w, "User-agent: *\nDisallow: /a\nDisallow: /b\n")
	}))
	t.Cleanup(srv.Close)

	cache := newBodyCache()
	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	hooks := &requestHooks{}
	limit := &requestLimit{}

	first, err := cache.fetch(context.Background(), client, hooks, limit, srv.URL+"/robots.txt", 10)
	require.NoError(t, err)
	require.Len(t, first.body, 10)
	require.True(t, first.truncated)

	second, err := cache.fetch(context.Background(), client, hooks, limit, srv.URL+"/robots.txt", 10)
	require.NoError(t, err)
	require.Len(t, second.body, 10)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 2, requests, "a truncated body was served from the cache")
}

// The budget counts what an entry costs, and an entry keeps its headers as well
// as its body: a small body with large headers must not be admitted for free.
func TestTheCacheBudgetCountsTheHeaders(t *testing.T) {
	header := http.Header{}
	header.Set("X-Filler", strings.Repeat("a", maxCachedKnownFileBytes))
	file := &knownFile{status: 200, header: header, body: []byte("short")}
	require.Greater(t, file.size(), maxCachedKnownFileBytes)
	require.Greater(t, file.size(), len(file.body), "the headers were not counted")

	cache := newBodyCache()
	cache.put("https://large.test/robots.txt", file)
	_, ok := cache.get("https://large.test/robots.txt")
	require.False(t, ok, "an entry whose headers push it past the budget was kept")

	// the same body without those headers is kept
	cache.put("https://small.test/robots.txt", &knownFile{status: 200, body: []byte("short")})
	_, ok = cache.get("https://small.test/robots.txt")
	require.True(t, ok)
}

// A URL read again replaces its entry rather than paying for a second one, and
// a replacement that does not fit leaves the entry it would have replaced.
func TestAnEntryReplacedIsChargedOnce(t *testing.T) {
	cache := newBodyCache()
	key := "https://a.test/robots.txt"
	first := &knownFile{status: 200, body: []byte("first")}
	cache.put(key, first)
	cache.put(key, first)
	cache.put(key, first)

	cache.mu.Lock()
	kept := cache.kept
	cache.mu.Unlock()
	require.Equal(t, first.size(), kept, "the same URL was charged more than once")

	second := &knownFile{status: 200, body: []byte("second")}
	cache.put(key, second)
	keptFile, ok := cache.get(key)
	require.True(t, ok)
	require.Equal(t, second, keptFile)
	cache.mu.Lock()
	require.Equal(t, second.size(), cache.kept)
	// the cache is full, so an entry that does not fit leaves the one there
	cache.kept = maxCachedKnownFileBytes + 1
	cache.mu.Unlock()

	third := &knownFile{status: 200, body: []byte("third-entry")}
	cache.put(key, third)
	keptFile, ok = cache.get(key)
	require.True(t, ok)
	require.Equal(t, second, keptFile, "an entry that did not fit replaced the one that was there")
}

// A seed whose fetch was canceled or timed out answers only itself: a waiter
// whose context is still live asks the host for the file.
func TestAWaiterAsksAgainWhenTheLeaderWasCanceled(t *testing.T) {
	for _, leaderErr := range []error{context.Canceled, context.DeadlineExceeded} {
		t.Run(leaderErr.Error(), func(t *testing.T) {
			var mu sync.Mutex
			requests := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				requests++
				mu.Unlock()
				_, _ = fmt.Fprint(w, "User-agent: *\nDisallow: /a\n")
			}))
			t.Cleanup(srv.Close)

			cache := newBodyCache()
			// the seed that was fetching gave up before the host answered
			done := make(chan struct{})
			close(done)
			cache.inflight[srv.URL+"/robots.txt"] = &inflightFetch{done: done, err: leaderErr, leaderCtxEnded: true}

			client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
			file, err := cache.fetch(context.Background(), client, &requestHooks{}, &requestLimit{}, srv.URL+"/robots.txt", maxRobotsSize)
			require.NoError(t, err)
			require.NotNil(t, file)
			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, 1, requests, "the waiter was answered with another caller's cancellation")
		})
	}
}

// A host that does not answer within the client timeout gives the same answer
// to every seed waiting on the one fetch: only the leader asks the host.
func TestWaitersShareTheHostTimeout(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)

	cache := newBodyCache()
	options := retryablehttp.DefaultOptionsSingle
	options.Timeout = 100 * time.Millisecond
	options.RetryMax = 0
	client := retryablehttp.NewClient(options)
	hooks := &requestHooks{}
	limit := &requestLimit{}

	const seeds = 4
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, seeds)
	for i := 0; i < seeds; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = cache.fetch(context.Background(), client, hooks, limit, srv.URL+"/robots.txt", maxRobotsSize)
		}(i)
	}
	close(start)
	wg.Wait()

	for i := range errs {
		require.Error(t, errs[i])
	}
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, requests, "waiters asked the host again after its timeout")
}

// A waiter that needs more of a file than the seed before it kept reads it
// again, rather than taking the short body.
func TestAWaiterReadsAgainWhenTheLeaderKeptLess(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	body := "User-agent: *\nDisallow: /first\nDisallow: /second\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)

	cache := newBodyCache()
	done := make(chan struct{})
	close(done)
	short := &knownFile{status: http.StatusOK, body: []byte("User-agent: *"), truncated: true, limit: 16}
	cache.inflight[srv.URL+"/robots.txt"] = &inflightFetch{done: done, file: short}

	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	file, err := cache.fetch(context.Background(), client, &requestHooks{}, &requestLimit{}, srv.URL+"/robots.txt", maxRobotsSize)
	require.NoError(t, err)
	require.Equal(t, body, string(file.body), "the waiter took a body cut at another seed's limit")
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, requests)
}
