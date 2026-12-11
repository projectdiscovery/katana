package common

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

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
