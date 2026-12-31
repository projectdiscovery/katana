package common

import (
	"net"
	"net/http"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestBuildHttpClient_InvalidProxyReturnsError(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	tests := []struct {
		name           string
		proxy          string
		forbiddenParts []string
	}{
		{
			name:  "scheme-less ip",
			proxy: "127.0.0.1:8080",
		},
		{
			name:           "unescaped percent in credentials",
			proxy:          "http://alice:supersecret%zz@127.0.0.1:8080",
			forbiddenParts: []string{"alice", "supersecret", "%zz"},
		},
		{
			name:           "unescaped hash in credentials",
			proxy:          "http://alice:supersecret#1@127.0.0.1:1",
			forbiddenParts: []string{"alice", "supersecret"},
		},
		{
			name:           "unescaped slash in credentials",
			proxy:          "http://alice:supersecret/1@127.0.0.1:1",
			forbiddenParts: []string{"alice", "supersecret"},
		},
		{
			name:           "unescaped question mark in credentials",
			proxy:          "http://alice:supersecret?1@127.0.0.1:1",
			forbiddenParts: []string{"alice", "supersecret"},
		},
		{
			name:           "invalid port with credentials",
			proxy:          "http://alice:supersecret@127.0.0.1:badport",
			forbiddenParts: []string{"alice", "supersecret"},
		},
		{
			name:  "missing scheme",
			proxy: "://127.0.0.1:8080",
		},
		{
			name:  "missing host",
			proxy: "http://",
		},
		{
			name:  "scheme-less hostname",
			proxy: "localhost:8080",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5, Proxy: tc.proxy}, nil, nil)
			require.Error(t, err, "invalid proxy %q must fail BuildHttpClient", tc.proxy)
			require.Nil(t, client)
			for _, secret := range tc.forbiddenParts {
				require.NotContains(t, err.Error(), secret, "proxy error must not leak credentials")
			}
		})
	}
}

func TestBuildHttpClient_ValidProxyConfigured(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	// Use a closed loopback port so proxyutil.IsBurp fails immediately with
	// ECONNREFUSED instead of blocking on a protocol mismatch.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	closedAddr := ln.Addr().String()
	require.NoError(t, ln.Close())

	tests := []struct {
		name  string
		proxy string
	}{
		{name: "http proxy", proxy: "http://" + closedAddr},
		{name: "http proxy with credentials", proxy: "http://user:pass@" + closedAddr},
		{name: "https proxy", proxy: "https://" + closedAddr},
		{name: "socks5 proxy", proxy: "socks5://" + closedAddr},
		{name: "socks5h proxy", proxy: "socks5h://" + closedAddr},
	}

	sampleReq, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	require.NoError(t, err)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5, Proxy: tc.proxy}, nil, nil)
			require.NoError(t, err)
			require.NotNil(t, client)

			tr, ok := client.HTTPClient.Transport.(*http.Transport)
			require.True(t, ok)
			require.NotNil(t, tr.Proxy)

			resolved, err := tr.Proxy(sampleReq)
			require.NoError(t, err)
			require.Equal(t, tc.proxy, resolved.String())
		})
	}
}

func TestNewShared_InvalidProxyFails(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	shared, err := NewShared(&types.CrawlerOptions{
		Dialer: dialer,
		Options: &types.Options{
			Timeout:    5,
			Proxy:      "127.0.0.1:8080",
			KnownFiles: "all",
		},
	})
	require.Error(t, err)
	require.Nil(t, shared)
}

func TestNewCrawlSessionWithURL_InvalidProxyFails(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	shared, _ := newTestShared(1, func(o *types.Options) {
		o.Timeout = 5
		o.Proxy = "127.0.0.1:8080"
	})
	shared.Options.Dialer = dialer

	session, err := shared.NewCrawlSessionWithURL("http://127.0.0.1:1")
	require.Error(t, err)
	require.Nil(t, session)
}
