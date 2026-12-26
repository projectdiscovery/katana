package common

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"sync"
	"testing"

	"github.com/projectdiscovery/networkpolicy"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
	"github.com/stretchr/testify/require"
)

type mockFilter struct {
	seen map[string]bool
}

func newMockFilter() *mockFilter {
	return &mockFilter{seen: make(map[string]bool)}
}

func (f *mockFilter) Close()                      {}
func (f *mockFilter) UniqueContent(_ []byte) bool { return true }
func (f *mockFilter) IsCycle(_ string) bool       { return false }
func (f *mockFilter) UniqueURL(url string) bool {
	if f.seen[url] {
		return false
	}
	f.seen[url] = true
	return true
}

func (f *mockFilter) HasURL(url string) bool { return f.seen[url] }

type mockWriter struct {
	mu      sync.Mutex
	results []*output.Result
}

func (w *mockWriter) Close() error { return nil }
func (w *mockWriter) Write(r *output.Result) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.results = append(w.results, r)
	return nil
}
func (w *mockWriter) WriteErr(_ *output.Error) error { return nil }
func (w *mockWriter) GetResultCount() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return int64(len(w.results))
}

func newTestShared(maxDepth int, opts ...func(*types.Options)) (*Shared, *mockWriter) {
	writer := &mockWriter{}
	scopeManager, _ := scope.NewManager(nil, nil, "", true)

	o := &types.Options{
		MaxDepth: maxDepth,
		Strategy: "depth-first",
	}
	for _, fn := range opts {
		fn(o)
	}

	crawlerOpts := &types.CrawlerOptions{
		Options:             o,
		OutputWriter:        writer,
		UniqueFilter:        newMockFilter(),
		ScopeManager:        scopeManager,
		ExtensionsValidator: extensions.NewValidator(nil, nil, true),
	}

	shared := &Shared{
		Options: crawlerOpts,
	}
	return shared, writer
}

func TestEnqueueMaxDepthOutputsDiscoveredURLs(t *testing.T) {
	t.Run("URLs within max depth are enqueued", func(t *testing.T) {
		shared, writer := newTestShared(2)
		q, _ := queue.New("depth-first")

		shared.Enqueue(q, &navigation.Request{
			Method: http.MethodGet,
			URL:    "https://example.com/page",
			Depth:  1,
		})

		require.Equal(t, 0, len(writer.results), "URL within depth should be enqueued, not output")
		item := <-q.Pop()
		require.NotNil(t, item, "URL within depth should be in the queue")
	})

	t.Run("URLs exceeding max depth are output but not enqueued", func(t *testing.T) {
		shared, writer := newTestShared(1)
		q, _ := queue.New("depth-first")

		shared.Enqueue(q, &navigation.Request{
			Method: http.MethodGet,
			URL:    "https://example.com/deep",
			Depth:  2,
		})

		require.Equal(t, 1, len(writer.results), "URL beyond max depth should be output")
		require.Equal(t, "https://example.com/deep", writer.results[0].Request.URL)
		require.Equal(t, ErrMaxDepthReached.Error(), writer.results[0].Error)
		require.Equal(t, 0, q.Len(), "URL beyond max depth should not be in the queue")
	})

	t.Run("URLs at exact max depth are enqueued normally", func(t *testing.T) {
		shared, writer := newTestShared(2)
		q, _ := queue.New("depth-first")

		shared.Enqueue(q, &navigation.Request{
			Method: http.MethodGet,
			URL:    "https://example.com/page",
			Depth:  2,
		})

		require.Equal(t, 0, len(writer.results), "URL at exact max depth should be enqueued, not output")
		item := <-q.Pop()
		require.NotNil(t, item, "URL at exact max depth should be in the queue")
	})

	t.Run("multiple URLs beyond max depth are all output", func(t *testing.T) {
		shared, writer := newTestShared(1)
		q, _ := queue.New("depth-first")

		shared.Enqueue(q,
			&navigation.Request{Method: http.MethodGet, URL: "https://example.com/a", Depth: 2},
			&navigation.Request{Method: http.MethodGet, URL: "https://example.com/b", Depth: 2},
			&navigation.Request{Method: http.MethodGet, URL: "https://example.com/c", Depth: 3},
		)

		require.Equal(t, 3, len(writer.results), "all URLs beyond max depth should be output")
	})

	t.Run("discovered URLs do not consume uniqueness filter", func(t *testing.T) {
		shared, writer := newTestShared(2)
		q, _ := queue.New("depth-first")

		shared.Enqueue(q, &navigation.Request{
			Method: http.MethodGet,
			URL:    "https://example.com/page",
			Depth:  3,
		})
		require.Equal(t, 1, len(writer.results), "URL beyond depth should be output")

		shared.Enqueue(q, &navigation.Request{
			Method: http.MethodGet,
			URL:    "https://example.com/page",
			Depth:  1,
		})

		item := <-q.Pop()
		require.NotNil(t, item, "same URL at valid depth should still be enqueued after being discovered at max depth")
		req := item.(*navigation.Request)
		require.Equal(t, "https://example.com/page", req.URL)
	})
}

func TestEnqueueDomainPageBudget(t *testing.T) {
	withBudget := func(n int) func(*types.Options) {
		return func(o *types.Options) { o.MaxDomainPages = n }
	}

	t.Run("URLs within budget are enqueued", func(t *testing.T) {
		shared, _ := newTestShared(10, withBudget(5))
		q, _ := queue.New("depth-first")

		shared.Enqueue(q, &navigation.Request{
			Method: http.MethodGet, URL: "https://example.com/a", Depth: 1, RootHostname: "example.com",
		})

		require.Equal(t, 1, q.Len())
	})

	t.Run("URLs beyond budget are dropped", func(t *testing.T) {
		shared, _ := newTestShared(10, withBudget(2))
		q, _ := queue.New("depth-first")

		shared.DomainCounter("example.com").Store(2)

		shared.Enqueue(q, &navigation.Request{
			Method: http.MethodGet, URL: "https://example.com/c", Depth: 1, RootHostname: "example.com",
		})

		require.Equal(t, 0, q.Len())
	})

	t.Run("budget is per domain", func(t *testing.T) {
		shared, _ := newTestShared(10, withBudget(1))
		q, _ := queue.New("depth-first")

		shared.DomainCounter("a.com").Store(1)

		shared.Enqueue(q,
			&navigation.Request{Method: http.MethodGet, URL: "https://a.com/x", Depth: 1, RootHostname: "a.com"},
			&navigation.Request{Method: http.MethodGet, URL: "https://b.com/y", Depth: 1, RootHostname: "b.com"},
		)

		require.Equal(t, 1, q.Len())
		item := <-q.Pop()
		req := item.(*navigation.Request)
		require.Equal(t, "https://b.com/y", req.URL)
	})

	t.Run("zero budget means unlimited", func(t *testing.T) {
		shared, _ := newTestShared(10)
		q, _ := queue.New("depth-first")

		for i := range 100 {
			shared.Enqueue(q, &navigation.Request{
				Method: http.MethodGet, URL: fmt.Sprintf("https://example.com/%d", i), Depth: 1, RootHostname: "example.com",
			})
		}

		require.Equal(t, 100, q.Len())
	})
}

func TestDoReportsWebSocketURLsWithoutRequesting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	shared, writer := newTestShared(2, func(o *types.Options) { o.Concurrency = 2 })
	shared.hostBackoffs = newTestBackoffCache()
	q, err := queue.New("depth-first")
	require.NoError(t, err)
	q.EnableTracking()
	for _, u := range []string{"wss://example.com/socket", "https://example.com/page"} {
		q.Push(&navigation.Request{Method: http.MethodGet, URL: u, SkipValidation: true}, 0)
	}
	session := &CrawlSession{Ctx: ctx, CancelFunc: cancel, Hostname: "example.com", Queue: q}

	var requested []string
	var mu sync.Mutex
	err = shared.Do(session, func(_ *CrawlSession, req *navigation.Request) (*navigation.Response, error) {
		mu.Lock()
		requested = append(requested, req.URL)
		mu.Unlock()
		return &navigation.Response{StatusCode: http.StatusOK}, nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{"https://example.com/page"}, requested)

	var written []string
	for _, r := range writer.results {
		written = append(written, r.Request.URL)
	}
	require.ElementsMatch(t, []string{"wss://example.com/socket", "https://example.com/page"}, written)

	// a tracked item that is done is not in flight, so a checkpoint taken now
	// does not carry the websocket url over to a resumed run
	_, active := q.Snapshot()
	require.Empty(t, active)
}

// an exclusion written in a host's own script holds for the ASCII form the crawl
// requests for it
func TestValidateNetworkPolicyExcludesAnInternationalizedHost(t *testing.T) {
	policy := &networkpolicy.NetworkPolicy{DenyRules: map[string]*regexp.Regexp{"idn": regexp.MustCompile(`例子\.中国`)}}

	require.False(t, ValidateNetworkPolicy(policy, "https://xn--fsqu00a.xn--fiqs8s/x"))
	require.True(t, ValidateNetworkPolicy(policy, "https://example.com/x"))

	// an exclusion that names a port holds for the ASCII form the crawl
	// requests, and only for that port
	withPort := &networkpolicy.NetworkPolicy{DenyRules: map[string]*regexp.Regexp{"idn-port": regexp.MustCompile(`例子\.中国:8443$`)}}
	require.False(t, ValidateNetworkPolicy(withPort, "https://xn--fsqu00a.xn--fiqs8s:8443/x"))
	require.True(t, ValidateNetworkPolicy(withPort, "https://xn--fsqu00a.xn--fiqs8s:9443/x"))
}
