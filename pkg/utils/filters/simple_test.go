package filters

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// Workers enqueue what they find concurrently, so a URL found by two of them at
// once must still be reported as unique to exactly one.
func TestSimpleUniqueURLConcurrent(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	defer filter.Close()

	const urls, workers = 200, 16
	var unique [urls]atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < urls; i++ {
				if filter.UniqueURL(fmt.Sprintf("https://example.com/page/%d", i)) {
					unique[i].Add(1)
				}
			}
		}()
	}
	close(start)
	wg.Wait()

	for i := range unique {
		require.Equal(t, int32(1), unique[i].Load(), "url %d", i)
	}
}

func TestSimpleUniqueContentConcurrent(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	defer filter.Close()

	const bodies, workers = 200, 16
	var unique [bodies]atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < bodies; i++ {
				if filter.UniqueContent([]byte(fmt.Sprintf("<html>%d</html>", i))) {
					unique[i].Add(1)
				}
			}
		}()
	}
	close(start)
	wg.Wait()

	for i := range unique {
		require.Equal(t, int32(1), unique[i].Load(), "body %d", i)
	}
}

func TestSimpleHasURL(t *testing.T) {
	filter, err := NewSimple()
	require.Nil(t, err)
	defer filter.Close()

	require.False(t, filter.HasURL("https://example.com/a"), "unseen URL reported as seen")
	require.True(t, filter.UniqueURL("https://example.com/a"))
	require.True(t, filter.HasURL("https://example.com/a"), "seen URL not reported")
	require.True(t, filter.HasURL("https://example.com/a"), "HasURL consumed the URL")
}
