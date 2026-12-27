package common

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/stretchr/testify/require"
)

// a library caller can pass a seed in a host's own script: it is enqueued in
// the ASCII form the crawl requests
func TestCrawlSessionRequestsAnInternationalizedSeedInASCII(t *testing.T) {
	shared, _ := newTestShared(1)

	session, err := shared.NewCrawlSessionWithURL("https://例子.中国/dir/")
	require.NoError(t, err)

	item := <-session.Queue.Pop()
	require.NotNil(t, item)
	request, ok := item.(*navigation.Request)
	require.True(t, ok)
	require.Equal(t, "https://xn--fsqu00a.xn--fiqs8s/dir/", request.URL)
}
