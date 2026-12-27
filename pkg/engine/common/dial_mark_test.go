package common

import (
	"net"
	"net/http"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// The dialer returns its errors without the *net.OpError, so a failed dial or a
// handshake reset is told by the mark BuildHttpClient puts on what the dialer
// returns, not by the error's type.
func TestADialFailureOfTheClientIsNotSent(t *testing.T) {
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedAddr := closed.Addr().String()
	require.NoError(t, closed.Close())

	reset, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = reset.Close() }()
	go func() {
		for {
			conn, acceptErr := reset.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil)
	require.NoError(t, err)

	targets := map[string]string{"refused dial": "http://" + closedAddr, "handshake reset": "https://" + reset.Addr().String()}
	for name, target := range targets {
		req, reqErr := http.NewRequest(http.MethodPost, target, nil)
		require.NoError(t, reqErr)
		_, doErr := client.HTTPClient.Do(req)
		require.Error(t, doErr, name)
		require.True(t, requestNotSent(doErr), "%s was taken for a request that may have been sent: %v", name, doErr)
	}
}
