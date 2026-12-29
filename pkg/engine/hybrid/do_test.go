package hybrid

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod"
	"github.com/remeh/sizedwaitgroup"
	"github.com/stretchr/testify/require"
)

// TestDoKeepsConsumingAfterSlowPage checks that links found by a page that
// loads for longer than the queue idle timeout are still crawled. The queue
// closes its channel after Options.Timeout seconds without items, which used to
// end the crawl while the slow page was still in flight.
func TestDoKeepsConsumingAfterSlowPage(t *testing.T) {
	for _, agents := range []int{1, 3} {
		t.Run(map[int]string{1: "single", 3: "agents"}[agents], func(t *testing.T) {
			opts := hookTestOptions(nil)
			opts.Timeout = 1
			opts.MaxDepth = 3
			options, err := types.NewCrawlerOptions(opts)
			require.NoError(t, err)
			t.Cleanup(func() { _ = options.Close() })
			shared, err := common.NewShared(options)
			require.NoError(t, err)

			c := &Crawler{Shared: shared}
			for i := 0; i < agents; i++ {
				c.agents = append(c.agents, &browserAgent{browser: &rod.Browser{}})
			}

			session, err := c.NewCrawlSessionWithURL("http://example.test/")
			require.NoError(t, err)
			defer session.CancelFunc()

			var mu sync.Mutex
			var visited []string
			pages := map[string]string{
				"/":     `<a href="/slow">slow</a>`,
				"/slow": `<a href="/next">next</a>`,
				"/next": ``,
			}
			doRequest := func(s *common.CrawlSession, req *navigation.Request) (*navigation.Response, error) {
				path := strings.TrimPrefix(req.URL, "http://example.test")
				mu.Lock()
				visited = append(visited, path)
				mu.Unlock()
				if path == "/slow" {
					time.Sleep(2500 * time.Millisecond)
				}
				body := pages[path]
				reader, _ := goquery.NewDocumentFromReader(bytes.NewReader([]byte(body)))
				httpReq, _ := http.NewRequest(http.MethodGet, req.URL, nil)
				return &navigation.Response{
					Resp:         &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/html"}}, Request: httpReq},
					Body:         body,
					Reader:       reader,
					StatusCode:   http.StatusOK,
					Depth:        req.Depth + 1,
					RootHostname: s.Hostname,
				}, nil
			}

			require.NoError(t, c.Do(session, doRequest))
			mu.Lock()
			defer mu.Unlock()
			require.Contains(t, visited, "/next", "link found by the slow page must be crawled; visited %v", visited)
		})
	}
}

type recordingWriter struct {
	mu      sync.Mutex
	results []*output.Result
}

func (w *recordingWriter) Close() error { return nil }
func (w *recordingWriter) Write(r *output.Result) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.results = append(w.results, r)
	return nil
}
func (w *recordingWriter) WriteErr(_ *output.Error) error { return nil }
func (w *recordingWriter) GetResultCount() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return int64(len(w.results))
}

func TestDoReportsWebSocketURLsWithoutRequesting(t *testing.T) {
	for _, agents := range []int{1, 3} {
		t.Run(map[int]string{1: "single", 3: "agents"}[agents], func(t *testing.T) {
			opts := hookTestOptions(nil)
			opts.Timeout = 1
			opts.MaxDepth = 2
			options, err := types.NewCrawlerOptions(opts)
			require.NoError(t, err)
			origWriter := options.OutputWriter
			writer := &recordingWriter{}
			options.OutputWriter = writer
			t.Cleanup(func() {
				_ = origWriter.Close()
				_ = options.Close()
			})

			shared, err := common.NewShared(options)
			require.NoError(t, err)
			shared.EnableCheckpoint()

			c := &Crawler{Shared: shared}
			for i := 0; i < agents; i++ {
				c.agents = append(c.agents, &browserAgent{browser: &rod.Browser{}})
			}

			session, err := c.NewCrawlSessionWithURL("http://example.test/")
			require.NoError(t, err)
			defer session.CancelFunc()

			session.Queue.Push(&navigation.Request{Method: http.MethodGet, URL: "wss://example.test/ws", Depth: 1}, 1)
			session.Queue.Push(&navigation.Request{Method: http.MethodGet, URL: "ws://other.test/ws", Depth: 1}, 1)

			var mu sync.Mutex
			var requested []string
			doRequest := func(s *common.CrawlSession, req *navigation.Request) (*navigation.Response, error) {
				mu.Lock()
				requested = append(requested, req.URL)
				mu.Unlock()
				httpReq, _ := http.NewRequest(http.MethodGet, req.URL, nil)
				reader, _ := goquery.NewDocumentFromReader(bytes.NewReader(nil))
				return &navigation.Response{
					Resp:         &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/html"}}, Request: httpReq},
					Reader:       reader,
					StatusCode:   http.StatusOK,
					Depth:        req.Depth + 1,
					RootHostname: s.Hostname,
				}, nil
			}

			require.NoError(t, c.Do(session, doRequest))

			mu.Lock()
			require.Equal(t, []string{"http://example.test/"}, requested)
			mu.Unlock()

			writer.mu.Lock()
			var written []string
			for _, r := range writer.results {
				written = append(written, r.Request.URL)
			}
			writer.mu.Unlock()
			require.ElementsMatch(t, []string{"http://example.test/", "wss://example.test/ws"}, written)

			pending, active := session.Queue.Snapshot()
			require.Empty(t, pending, "no requests should remain queued after the crawl")
			require.Empty(t, active, "finished requests should be released from the tracked queue")
			state := shared.Checkpoint()["http://example.test/"]
			require.NotNil(t, state)
			require.Empty(t, state.Pending, "a checkpoint should not report finished requests as pending")
		})
	}
}

func waitForTrackedActive(t *testing.T, snapshot func() ([]interface{}, []interface{}), count int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, active := snapshot()
		if len(active) == count {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("tracked queue never reached %d active items, last count %d", count, len(active))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A request cancelled while it waits to be fetched is unfinished: a checkpoint
// has to keep it pending so a resumed crawl still requests it.
func TestDoKeepsCancelledRequestPendingInCheckpoint(t *testing.T) {
	for _, agents := range []int{1, 3} {
		t.Run(map[int]string{1: "single", 3: "agents"}[agents], func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			opts := hookTestOptions(nil)
			opts.Context = ctx
			opts.Timeout = 5
			opts.MaxDepth = 2
			opts.Delay = 1
			options, err := types.NewCrawlerOptions(opts)
			require.NoError(t, err)
			t.Cleanup(func() { _ = options.Close() })

			shared, err := common.NewShared(options)
			require.NoError(t, err)
			shared.EnableCheckpoint()

			c := &Crawler{Shared: shared}
			for i := 0; i < agents; i++ {
				c.agents = append(c.agents, &browserAgent{browser: &rod.Browser{}})
			}
			session, err := c.NewCrawlSessionWithURL("http://example.test/")
			require.NoError(t, err)
			defer session.CancelFunc()

			var mu sync.Mutex
			var requested []string
			doRequest := func(s *common.CrawlSession, req *navigation.Request) (*navigation.Response, error) {
				mu.Lock()
				requested = append(requested, req.URL)
				mu.Unlock()
				return nil, nil
			}

			done := make(chan struct{})
			go func() {
				_ = c.Do(session, doRequest)
				close(done)
			}()
			waitForTrackedActive(t, session.Queue.Snapshot, 1)
			cancel()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("crawl did not stop after cancellation")
			}

			mu.Lock()
			require.Empty(t, requested, "the cancelled request must not be fetched")
			mu.Unlock()
			state := shared.Checkpoint()["http://example.test/"]
			require.NotNil(t, state)
			var pending []string
			for _, r := range state.Pending {
				pending = append(pending, r.URL)
			}
			require.Contains(t, pending, "http://example.test/", "a request cancelled before it was made must stay pending")
		})
	}
}

func TestDoKeepsPageLimitSkippedRequestPendingInCheckpoint(t *testing.T) {
	opts := hookTestOptions(nil)
	opts.Timeout = 5
	opts.MaxDepth = 2
	opts.MaxDomainPages = 1
	options, err := types.NewCrawlerOptions(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	shared, err := common.NewShared(options)
	require.NoError(t, err)
	shared.EnableCheckpoint()

	c := &Crawler{Shared: shared}
	session, err := c.NewCrawlSessionWithURL("http://example.test/")
	require.NoError(t, err)
	defer session.CancelFunc()
	session.Queue.Push(&navigation.Request{
		Method:         http.MethodGet,
		URL:            "http://example.test/second",
		Depth:          1,
		RootHostname:   "example.test",
		SkipValidation: true,
	}, 1)

	var mu sync.Mutex
	var requested []string
	doRequest := func(s *common.CrawlSession, req *navigation.Request) (*navigation.Response, error) {
		mu.Lock()
		requested = append(requested, req.URL)
		mu.Unlock()
		httpReq, _ := http.NewRequest(http.MethodGet, req.URL, nil)
		reader, _ := goquery.NewDocumentFromReader(bytes.NewReader(nil))
		return &navigation.Response{
			Resp:         &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/html"}}, Request: httpReq},
			Reader:       reader,
			StatusCode:   http.StatusOK,
			Depth:        req.Depth + 1,
			RootHostname: s.Hostname,
		}, nil
	}

	require.NoError(t, c.Do(session, doRequest))
	mu.Lock()
	require.Len(t, requested, 1)
	requestedURL := requested[0]
	mu.Unlock()

	state := shared.Checkpoint()["http://example.test/"]
	require.NotNil(t, state)
	require.Len(t, state.Pending, 1, "the request skipped by the page limit must stay pending")
	require.NotEqual(t, requestedURL, state.Pending[0].URL)
}

func TestDoKeepsRateLimitedRequestPendingInCheckpoint(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opts := hookTestOptions(nil)
	opts.Context = ctx
	opts.Timeout = 5
	opts.MaxDepth = 2
	opts.HostRateLimit = 1
	opts.RateLimit = 0
	options, err := types.NewCrawlerOptions(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	shared, err := common.NewShared(options)
	require.NoError(t, err)
	shared.EnableCheckpoint()

	c := &Crawler{Shared: shared}
	session, err := c.NewCrawlSessionWithURL("http://example.test/")
	require.NoError(t, err)
	defer session.CancelFunc()
	session.Queue.Push(&navigation.Request{
		Method:         http.MethodGet,
		URL:            "http://example.test/second",
		Depth:          1,
		RootHostname:   "example.test",
		SkipValidation: true,
	}, 1)

	var mu sync.Mutex
	var requested []string
	doRequest := func(s *common.CrawlSession, req *navigation.Request) (*navigation.Response, error) {
		mu.Lock()
		requested = append(requested, req.URL)
		mu.Unlock()
		return nil, nil
	}

	done := make(chan struct{})
	go func() {
		_ = c.Do(session, doRequest)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		first := ""
		if len(requested) == 1 {
			first = requested[0]
		}
		requestedCount := len(requested)
		mu.Unlock()
		_, active := session.Queue.Snapshot()
		if requestedCount == 1 && len(active) == 1 {
			if req, ok := active[0].(*navigation.Request); ok && req.URL != first {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the second request never waited on the rate limit, requested %d active %d", requestedCount, len(active))
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("crawl did not stop after cancellation")
	}

	mu.Lock()
	require.Len(t, requested, 1, "the rate-limited request must not be fetched")
	requestedURL := requested[0]
	mu.Unlock()
	state := shared.Checkpoint()["http://example.test/"]
	require.NotNil(t, state)
	require.Len(t, state.Pending, 1, "the request cancelled while waiting on the rate limit must stay pending")
	require.NotEqual(t, requestedURL, state.Pending[0].URL)
}

func TestConsumeKeepsCancelledBrowserWaitPendingInCheckpoint(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opts := hookTestOptions(nil)
	opts.Context = ctx
	opts.Timeout = 5
	opts.MaxDepth = 2
	options, err := types.NewCrawlerOptions(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	shared, err := common.NewShared(options)
	require.NoError(t, err)
	shared.EnableCheckpoint()

	c := &Crawler{Shared: shared}
	session, err := c.NewCrawlSessionWithURL("http://example.test/")
	require.NoError(t, err)
	defer session.CancelFunc()

	var mu sync.Mutex
	var requested []string
	doRequest := func(s *common.CrawlSession, req *navigation.Request) (*navigation.Response, error) {
		mu.Lock()
		requested = append(requested, req.URL)
		mu.Unlock()
		return nil, nil
	}

	browserCh := make(chan *rod.Browser, 1)
	wg := sizedwaitgroup.New(1)
	consumeDone := make(chan struct{})
	go func() {
		c.consume(session, doRequest, browserCh, &wg)
		close(consumeDone)
	}()
	waitForTrackedActive(t, session.Queue.Snapshot, 1)
	cancel()
	select {
	case <-consumeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("consume did not stop after cancellation")
	}
	wg.Wait()

	mu.Lock()
	require.Empty(t, requested, "the request waiting for a browser must not be fetched")
	mu.Unlock()
	state := shared.Checkpoint()["http://example.test/"]
	require.NotNil(t, state)
	var pending []string
	for _, r := range state.Pending {
		pending = append(pending, r.URL)
	}
	require.Contains(t, pending, "http://example.test/", "a request cancelled while waiting for a browser must stay pending")
}

func TestDoKeepsEarlyNavigationFailurePendingInCheckpoint(t *testing.T) {
	hookErr := &earlyNavigationError{err: errors.New("hybrid: BeforeNavigate hook failed")}
	cases := []struct {
		name        string
		err         error
		cancelInReq bool
		wantPending bool
	}{
		{
			name:        "before-navigate-hook-error",
			err:         hookErr,
			wantPending: true,
		},
		{
			name:        "cancelled-before-navigation",
			err:         context.Canceled,
			cancelInReq: true,
			wantPending: true,
		},
		{
			name:        "cancelled-with-transport-error",
			err:         errors.New("net::ERR_ABORTED"),
			cancelInReq: true,
			wantPending: true,
		},
		{
			name:        "regular-navigation-error",
			err:         errors.New("net::ERR_CONNECTION_REFUSED"),
			wantPending: false,
		},
	}

	for _, tc := range cases {
		for _, agents := range []int{1, 3} {
			t.Run(tc.name+"/"+map[int]string{1: "single", 3: "agents"}[agents], func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				opts := hookTestOptions(nil)
				opts.Context = ctx
				opts.Timeout = 5
				opts.MaxDepth = 2
				options, err := types.NewCrawlerOptions(opts)
				require.NoError(t, err)
				t.Cleanup(func() { _ = options.Close() })

				shared, err := common.NewShared(options)
				require.NoError(t, err)
				shared.EnableCheckpoint()

				c := &Crawler{Shared: shared}
				for i := 0; i < agents; i++ {
					c.agents = append(c.agents, &browserAgent{browser: &rod.Browser{}})
				}
				session, err := c.NewCrawlSessionWithURL("http://example.test/")
				require.NoError(t, err)
				defer session.CancelFunc()

				doRequest := func(s *common.CrawlSession, req *navigation.Request) (*navigation.Response, error) {
					if tc.cancelInReq {
						cancel()
					}
					return nil, tc.err
				}

				_ = c.Do(session, doRequest)

				state := shared.Checkpoint()["http://example.test/"]
				require.NotNil(t, state)
				var pending []string
				for _, r := range state.Pending {
					pending = append(pending, r.URL)
				}
				if tc.wantPending {
					require.Contains(t, pending, "http://example.test/", "early navigation failure must stay pending for checkpoint resume")
				} else {
					require.NotContains(t, pending, "http://example.test/", "post-navigation failure should not remain pending")
				}
			})
		}
	}
}

func TestNewSharedEnablesCheckpoint(t *testing.T) {
	options, err := types.NewCrawlerOptions(hookTestOptions(nil))
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	shared, err := newShared(options)
	require.NoError(t, err)
	require.NotNil(t, shared.Checkpoint(), "hybrid crawler must checkpoint so -resume keeps pending requests")
}

func TestNavigateRequestKeepsExpiredTimeoutPending(t *testing.T) {
	opts := hookTestOptions(nil)
	options, err := types.NewCrawlerOptions(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	if err != nil {
		t.Skipf("browser unavailable: %v", err)
	}
	t.Cleanup(func() { _ = crawler.Close() })

	session, err := crawler.NewCrawlSessionWithURL("http://example.test/")
	require.NoError(t, err)
	session.Browser = crawler.browser
	// An expired page timeout is what the request has to survive. -timeout no
	// longer produces one: zero means the default timeout rather than a page
	// context that expired before the navigation, so the session is stopped
	// instead, which is the same already-expired context by the time the
	// navigation starts.
	session.Ctx, session.CancelFunc = context.WithCancel(session.Ctx)
	session.CancelFunc()
	t.Cleanup(session.Close)

	_, err = crawler.navigateRequest(session, &navigation.Request{Method: http.MethodGet, URL: "http://example.test/", Depth: 0})
	var earlyErr *earlyNavigationError
	require.ErrorAs(t, err, &earlyErr, "an expired navigation timeout must keep the request pending")
}

func TestDoCancelsDuringBackoff(t *testing.T) {
	for _, agents := range []int{1, 3} {
		t.Run(map[int]string{1: "single", 3: "agents"}[agents], func(t *testing.T) {
			opts := hookTestOptions(nil)
			opts.Timeout = 1
			opts.MaxDepth = 2
			options, err := types.NewCrawlerOptions(opts)
			require.NoError(t, err)
			t.Cleanup(func() { _ = options.Close() })

			shared, err := common.NewShared(options)
			require.NoError(t, err)
			for i := 0; i < 8; i++ {
				shared.RecordThrottle("throttled.example.test", 429, 0)
			}

			c := &Crawler{Shared: shared}
			for i := 0; i < agents; i++ {
				c.agents = append(c.agents, &browserAgent{browser: &rod.Browser{}})
			}

			session, err := c.NewCrawlSessionWithURL("http://throttled.example.test/")
			require.NoError(t, err)
			defer session.CancelFunc()

			ctx, cancel := context.WithTimeout(session.Ctx, 50*time.Millisecond)
			defer cancel()
			session.Ctx = ctx

			called := false
			start := time.Now()
			_ = c.Do(session, func(_ *common.CrawlSession, _ *navigation.Request) (*navigation.Response, error) {
				called = true
				return &navigation.Response{StatusCode: http.StatusOK}, nil
			})
			require.False(t, called)
			require.Less(t, time.Since(start), 2*time.Second)
		})
	}
}
