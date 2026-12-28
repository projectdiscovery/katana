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

	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 1}, nil, nil)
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

// A zero -timeout is not "no limit": BuildHttpClient sets the value only when it
// is positive, so the client keeps the default retryablehttp timeout it is
// built with. This is what makes a notice claiming the requests wait forever
// wrong, and what a crawl gets when -timeout is left at zero.
func TestBuildHttpClient_ZeroTimeoutKeepsTheDefault(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)

	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 0}, nil, nil)
	require.NoError(t, err)

	require.Equal(t, retryablehttp.DefaultOptionsSingle.Timeout, client.HTTPClient.Timeout,
		"a zero timeout leaves the client's own default in place")
	require.Positive(t, client.HTTPClient.Timeout, "and that default is a real limit, not an unlimited wait")
}
