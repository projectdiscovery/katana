package standard

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A Host header override, however it is cased, must reach req.Host: net/http
// ignores a Host entry in the header map and only sends req.Host.
func TestMakeRequestHostHeaderCaseInsensitive(t *testing.T) {
	for _, tc := range []struct {
		name           string
		crawlerHeaders map[string]string
		requestHeaders map[string]string
	}{
		{name: "exact case custom header", crawlerHeaders: map[string]string{"Host": "custom.example"}},
		{name: "lowercase custom header", crawlerHeaders: map[string]string{"host": "custom.example"}},
		{name: "uppercase custom header", crawlerHeaders: map[string]string{"HOST": "custom.example"}},
		{name: "lowercase request header", requestHeaders: map[string]string{"host": "custom.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotHost string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotHost = r.Host
				fmt.Fprintln(w, "ok")
			}))
			defer srv.Close()

			client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
			c := &Crawler{Shared: &common.Shared{
				Headers: tc.crawlerHeaders,
				Options: &types.CrawlerOptions{Options: &types.Options{BodyReadSize: 1 << 20, DisableUniqueFilter: true}},
			}}
			if c.Shared.Headers == nil {
				c.Shared.Headers = map[string]string{}
			}
			session := &common.CrawlSession{Ctx: context.Background(), HttpClient: client}
			_, err := c.makeRequest(session, &navigation.Request{Method: "GET", URL: srv.URL, Headers: tc.requestHeaders})
			require.NoError(t, err)
			require.Equal(t, "custom.example", gotHost, "the Host override must be sent regardless of header name case")
		})
	}
}
