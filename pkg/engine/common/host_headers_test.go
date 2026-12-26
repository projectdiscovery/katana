package common

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/stretchr/testify/require"
)

// -host-header values go only to their exact host, also when a redirect
// leaves it, and a host cookie is joined to the cookies already on the request.
func TestHostHeaderTransport(t *testing.T) {
	var mu sync.Mutex
	got := map[string]http.Header{}
	var port string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		mu.Lock()
		got[host+r.URL.Path] = r.Header.Clone()
		mu.Unlock()
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "http://localhost:"+port+"/landed", http.StatusFound)
		}
	}))
	defer srv.Close()
	port = strings.TrimPrefix(srv.URL, "http://127.0.0.1:")

	hostHeaders, err := utils.ParseHostHeaders([]string{"127.0.0.1=Cookie: tenant=a", "127.0.0.1=X-Tenant: a", "localhost=X-Tenant: b"})
	require.NoError(t, err)
	client := &http.Client{Transport: &hostHeaderTransport{base: http.DefaultTransport, hostHeaders: hostHeaders}}

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	req.Header.Set("Cookie", "shared=1")
	req.Header.Set("X-Other", "kept")
	resp, err := client.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, "shared=1; tenant=a", got["127.0.0.1/start"].Get("Cookie"))
	require.Equal(t, "a", got["127.0.0.1/start"].Get("X-Tenant"))
	require.Contains(t, got, "localhost/landed", "the redirect was not followed")
	require.Equal(t, "b", got["localhost/landed"].Get("X-Tenant"), "a redirect hop gets its own host's headers, not the first host's")
	require.NotContains(t, got["localhost/landed"].Get("Cookie"), "tenant=a")
	require.Equal(t, "kept", got["localhost/landed"].Get("X-Other"))
	require.Empty(t, req.Header.Get("X-Tenant"), "the caller's request must not change")
}

type closeCounter struct {
	http.RoundTripper
	closed int
}

func (c *closeCounter) CloseIdleConnections() { c.closed++ }

// The wrapper must keep what the plain transport gave the client: the HTTP/2
// fallback client and closing idle connections.
func TestHostHeaderTransportKeepsClientBehaviour(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	t.Cleanup(dialer.Close)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5, HostHeaders: []string{"example.com=X-Tenant: a"}}, nil, nil, nil)
	require.NoError(t, err)
	for _, c := range []*http.Client{client.HTTPClient, client.HTTPClient2} {
		wrapped, ok := c.Transport.(*hostHeaderTransport)
		require.True(t, ok, "both clients add the host headers")
		_, ok = wrapped.base.(*http.Transport)
		require.True(t, ok)
	}
	require.True(t, client.HTTPClient2.Transport.(*hostHeaderTransport).base.(*http.Transport).ForceAttemptHTTP2, "the HTTP/2 fallback client keeps HTTP/2")

	counter := &closeCounter{RoundTripper: http.DefaultTransport}
	(&http.Client{Transport: &hostHeaderTransport{base: counter}}).CloseIdleConnections()
	require.Equal(t, 1, counter.closed)
}
