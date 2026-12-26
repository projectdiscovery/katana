package common

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// The -timeout option has to bound a request. The retryablehttp client applies
// its own default of 30 seconds over the timeout set on the http.Client, so a
// server that never answered held each request for 30 seconds whatever
// -timeout said.
func TestBuildHttpClient_HonorsTimeoutOption(t *testing.T) {
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer ts.Close()
	defer close(release)

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)

	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 1}, nil, nil, nil)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", ts.URL, nil)
	require.NoError(t, err)

	start := time.Now()
	resp, err := client.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err, "a request that outlasts -timeout must fail")
	require.Less(t, time.Since(start), 5*time.Second)
}
