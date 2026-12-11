package common

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/projectdiscovery/katana/pkg/utils/filters"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
	"github.com/stretchr/testify/require"
)

// newSharedWithRealFilter builds a session whose unique filter is the real one,
// so the test measures the cycle check the crawler actually runs.
func newSharedWithRealFilter(t *testing.T, filter filters.Filter) *Shared {
	t.Helper()
	scopeManager, err := scope.NewManager(nil, nil, "", true)
	require.NoError(t, err)

	return &Shared{Options: &types.CrawlerOptions{
		Options:             &types.Options{MaxDepth: 3, Strategy: "depth-first"},
		OutputWriter:        &mockWriter{},
		UniqueFilter:        filter,
		ScopeManager:        scopeManager,
		ExtensionsValidator: extensions.NewValidator(nil, nil, true),
	}}
}

// A form body makes a put or patch key hundreds of kilobytes long, and the
// cycle check looks for a repeating sequence in time quadratic in the key, so a
// long key must reach the queue instead of stalling the crawl in that scan.
func TestEnqueueDoesNotCycleCheckLongKeys(t *testing.T) {
	filter, err := filters.NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	shared := newSharedWithRealFilter(t, filter)

	for _, size := range []int{36 * 1024, 256 * 1024} {
		body := strings.Repeat("item=1&", size/7)
		q, _ := queue.New("depth-first")
		start := time.Now()
		shared.Enqueue(q, &navigation.Request{
			Method: http.MethodPut,
			URL:    "https://example.com/cart/checkout",
			Body:   body,
			Depth:  1,
		})
		elapsed := time.Since(start)
		require.Less(t, elapsed, 500*time.Millisecond, "a %d byte key must not be scanned for cycles", len(body))
		require.Equal(t, 1, q.Len(), "the request must be enqueued, not dropped")
	}
}

// The bound is on the key handed to the check, not on the check: a short key
// that repeats is still dropped as a cycle.
func TestEnqueueStillDropsCyclicKeys(t *testing.T) {
	filter, err := filters.NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	shared := newSharedWithRealFilter(t, filter)

	// a url that keeps repeating the same path segment, which is what a crawl
	// loop looks like
	var url strings.Builder
	url.WriteString("https://example.com/")
	for i := 0; i < 12; i++ {
		fmt.Fprintf(&url, "abcdefghijk%04d/", i)
	}

	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{
		Method: http.MethodGet,
		URL:    url.String(),
		Depth:  1,
	})
	require.Equal(t, 0, q.Len(), "a repeating url is a cycle and must not be enqueued")
}

// A url past Chrome's own limit is dropped as a cycle, and that check is
// constant time, so it must not sit behind the bound on the quadratic scan.
func TestEnqueueDropsURLsPastChromeLimit(t *testing.T) {
	filter, err := filters.NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	shared := newSharedWithRealFilter(t, filter)

	long := "https://example.com/" + strings.Repeat("a", filters.MaxChromeURLLength)
	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: long, Depth: 1})
	require.Equal(t, 0, q.Len(), "a url past the chrome limit is a cycle and must not be enqueued")
}

// The bound is about the url, not the body: a put whose body is long still has
// its url checked, so a url that repeats is still dropped.
func TestEnqueueStillCycleChecksURLsWithLongBodies(t *testing.T) {
	filter, err := filters.NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	shared := newSharedWithRealFilter(t, filter)

	var cyclic strings.Builder
	cyclic.WriteString("https://example.com/")
	for i := 0; i < 12; i++ {
		fmt.Fprintf(&cyclic, "abcdefghijk%04d/", i)
	}

	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{
		Method: http.MethodPut,
		URL:    cyclic.String(),
		Body:   strings.Repeat("item=1&", 36*1024/7),
		Depth:  1,
	})
	require.Equal(t, 0, q.Len(), "the url repeats, so the request is a cycle whatever its body")
}
