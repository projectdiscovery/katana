package files

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A host that throttles every known file after the wait it asked for is asked
// twice, not once per file: the rest of the seed's files would each wait again
// before the crawl duration starts.
func TestKnownFilesStopWhenTheHostKeepsThrottling(t *testing.T) {
	var seen atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	options := retryablehttp.DefaultOptionsSingle
	options.RetryMax = 0
	known := New(retryablehttp.NewClient(options), "")

	requests, err := known.RequestWithContext(context.Background(), server.URL)
	require.NoError(t, err)
	require.Empty(t, requests)
	require.EqualValues(t, 2, seen.Load(), "the known files kept asking a host that throttles each of them")
}
