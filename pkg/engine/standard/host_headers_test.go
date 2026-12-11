package standard

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// -host-header values go only to their exact host, and a host cookie is
// joined to the -H cookie instead of replacing it.
func TestMakeRequestHostHeaders(t *testing.T) {
	var mu sync.Mutex
	got := map[string]http.Header{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got[strings.Split(r.Host, ":")[0]] = r.Header.Clone()
		mu.Unlock()
	}))
	defer srv.Close()
	port := strings.TrimPrefix(srv.URL, "http://127.0.0.1:")

	hostHeaders, err := utils.ParseHostHeaders([]string{"127.0.0.1=Cookie: tenant=a", "127.0.0.1=X-Tenant: a"})
	require.NoError(t, err)
	c := &Crawler{Shared: &common.Shared{
		Headers:     map[string]string{"Cookie": "shared=1"},
		HostHeaders: hostHeaders,
		Options:     &types.CrawlerOptions{Options: &types.Options{BodyReadSize: 1 << 20, DisableUniqueFilter: true}},
	}}
	// the default client's resolver does not know localhost on every runner
	client := retryablehttp.NewWithHTTPClient(&http.Client{}, retryablehttp.DefaultOptionsSingle)
	session := &common.CrawlSession{Ctx: context.Background(), HttpClient: client}
	for _, u := range []string{srv.URL + "/", "http://localhost:" + port + "/"} {
		_, err := c.makeRequest(session, &navigation.Request{Method: "GET", URL: u})
		require.NoError(t, err)
	}

	require.Equal(t, "shared=1; tenant=a", got["127.0.0.1"].Get("Cookie"))
	require.Equal(t, "a", got["127.0.0.1"].Get("X-Tenant"))
	require.Equal(t, "shared=1", got["localhost"].Get("Cookie"))
	require.Empty(t, got["localhost"].Get("X-Tenant"))
}
