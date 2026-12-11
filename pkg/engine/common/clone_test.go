package common

import (
	"context"
	"testing"

	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/stretchr/testify/require"
)

// A visit runs on a session of its own: it shares the crawl, and it keeps its
// own redirect bookkeeping so two visits reporting redirects at the same time
// cannot write into each other's map. The session is built field by field for
// that reason: it holds a sync.Map, which must not be copied by value.
func TestCrawlSessionClone(t *testing.T) {
	queue, err := queue.New("breadth-first")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	session := &CrawlSession{
		Ctx:        ctx,
		CancelFunc: cancel,
		Hostname:   "example.com",
		Queue:      queue,
	}

	clone := session.Clone()
	require.Same(t, session.Queue, clone.Queue, "a visit uses the crawl's queue")
	require.Equal(t, session.Ctx, clone.Ctx, "a visit uses the crawl's context")
	require.Equal(t, session.Hostname, clone.Hostname)
	require.NotSame(t, session, clone, "a visit runs on its own session")

	clone.redirects.Store("https://example.com/redirect", "target")
	_, shared := session.redirects.Load("https://example.com/redirect")
	require.False(t, shared, "the clone keeps its own redirect bookkeeping")
}
