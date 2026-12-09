package common

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/stretchr/testify/require"
)

// drain pops everything queued through one Pop channel: each Pop call starts a
// goroutine that takes one more item than it hands over.
func drain(t *testing.T, q *queue.Queue) []*navigation.Request {
	t.Helper()
	var out []*navigation.Request
	for item := range q.Pop() {
		out = append(out, item.(*navigation.Request))
		q.Done()
	}
	return out
}

func TestPathClimbRequestsParentsWithGET(t *testing.T) {
	shared, _ := newTestShared(10, func(o *types.Options) { o.PathClimb = true })
	q, _ := queue.New("depth-first")

	shared.Enqueue(q, &navigation.Request{
		Method: http.MethodPost, URL: "https://example.com/app/items/save", Body: "name=a", Depth: 1, RootHostname: "example.com",
	})

	byURL := map[string]*navigation.Request{}
	for _, r := range drain(t, q) {
		byURL[r.URL] = r
	}
	require.Len(t, byURL, 3)
	require.Equal(t, http.MethodPost, byURL["https://example.com/app/items/save"].Method)
	for _, parent := range []string{"https://example.com/app/items", "https://example.com/app"} {
		r, ok := byURL[parent]
		require.True(t, ok, parent)
		require.Equal(t, http.MethodGet, r.Method, parent)
		require.Empty(t, r.Body, parent)
		require.Equal(t, "path-climb", r.Tag, parent)
	}
}

func TestPathClimbKeepsEncodedSegmentsInParents(t *testing.T) {
	shared, _ := newTestShared(10, func(o *types.Options) { o.PathClimb = true })
	q, _ := queue.New("depth-first")

	shared.Enqueue(q, &navigation.Request{
		Method: http.MethodGet, URL: "https://example.com/a%3Fb/c/d", Depth: 1, RootHostname: "example.com",
	})

	var urls []string
	for _, r := range drain(t, q) {
		urls = append(urls, r.URL)
	}
	require.ElementsMatch(t, []string{"https://example.com/a%3Fb/c/d", "https://example.com/a%3Fb/c", "https://example.com/a%3Fb"}, urls)
}
