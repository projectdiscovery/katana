package common

import (
	"fmt"
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/filters"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/stretchr/testify/require"
)

// newSharedWithCycleFilter builds a session whose unique filter is the real one,
// so the test runs the cycle check the crawler runs.
func newSharedWithCycleFilter(t *testing.T) *Shared {
	t.Helper()
	filter, err := filters.NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	return newSharedWithRealFilter(t, filter)
}

// A url that repeats one block is a cycle at any length. The check used to stop
// at four kilobytes because it compared every pair of positions, so a loop whose
// url had grown past that was crawled until Chrome's own two megabyte limit.
func TestEnqueueDropsLongRepeatingURLs(t *testing.T) {
	shared := newSharedWithCycleFilter(t)

	for _, size := range []int{5 * 1024, 64 * 1024, 200 * 1024} {
		var url strings.Builder
		url.WriteString("https://example.com/")
		for url.Len() < size {
			url.WriteString("abcdefghijk/")
		}

		q, _ := queue.New("depth-first")
		shared.Enqueue(q, &navigation.Request{Method: "GET", URL: url.String(), Depth: 1})
		require.Equal(t, 0, q.Len(), "a %d byte url that repeats one block is a cycle", url.Len())
	}
}

// A long url that repeats nothing is still crawled.
func TestEnqueueKeepsLongUniqueURLs(t *testing.T) {
	shared := newSharedWithCycleFilter(t)

	var url strings.Builder
	url.WriteString("https://example.com/")
	// every segment carries its own counter, so no window of the url repeats
	for i := 0; url.Len() < 64*1024; i++ {
		fmt.Fprintf(&url, "s%d/", i)
	}

	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: "GET", URL: url.String(), Depth: 1})
	require.Equal(t, 1, q.Len(), "a long url that repeats nothing must be enqueued")
}
