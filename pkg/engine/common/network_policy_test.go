package common

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/stretchr/testify/require"
)

func newExcludePolicy(t *testing.T, excludes ...string) *networkpolicy.NetworkPolicy {
	t.Helper()

	np, err := networkpolicy.New(networkpolicy.Options{DenyList: excludes})
	require.NoError(t, err)
	return np
}

// A host the -exclude policy denies is not requested when a crawled page links
// to it. The runner checks the policy on the seed targets only, so without the
// check in Enqueue every discovered link to an excluded host is fetched.
func TestEnqueueSkipsExcludedHost(t *testing.T) {
	shared, writer := newTestShared(3)
	shared.Options.NetworkPolicy = newExcludePolicy(t, "10.0.0.1")
	q, _ := queue.New("depth-first")

	shared.Enqueue(q,
		&navigation.Request{Method: http.MethodGet, URL: "http://10.0.0.1/admin", Depth: 1},
		&navigation.Request{Method: http.MethodGet, URL: "https://example.com/page", Depth: 1},
	)

	require.Equal(t, 1, q.Len(), "only the host the policy allows is queued")
	item := <-q.Pop()
	require.NotNil(t, item)
	require.Equal(t, "https://example.com/page", item.(*navigation.Request).URL)
	require.Empty(t, writer.results, "an excluded URL is not reported as a crawl result")
}

// The policy covers a regex exclusion as well as an address, and it keeps
// applying at every depth.
func TestEnqueueSkipsExcludedRegexAtAnyDepth(t *testing.T) {
	shared, _ := newTestShared(5)
	shared.Options.NetworkPolicy = newExcludePolicy(t, `excluded\.test`)
	q, _ := queue.New("depth-first")

	shared.Enqueue(q,
		&navigation.Request{Method: http.MethodGet, URL: "https://excluded.test/page", Depth: 1},
		&navigation.Request{Method: http.MethodGet, URL: "https://excluded.test/deep/page", Depth: 4},
		&navigation.Request{Method: http.MethodGet, URL: "https://example.com/page", Depth: 1},
	)

	require.Equal(t, 1, q.Len(), "no URL on the excluded host is queued at any depth")
	item := <-q.Pop()
	require.NotNil(t, item)
	require.Equal(t, "https://example.com/page", item.(*navigation.Request).URL)
}

// Without -exclude nothing is filtered.
func TestEnqueueKeepsURLsWithoutExcludePolicy(t *testing.T) {
	shared, _ := newTestShared(3)
	q, _ := queue.New("depth-first")

	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "http://10.0.0.1/admin", Depth: 1})

	require.Equal(t, 1, q.Len())
}
