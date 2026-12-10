package hybrid

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// newAuthProxy starts a plain-HTTP forward proxy that demands Basic auth and
// forwards authorized requests, counting how many arrive authorized.
func newAuthProxy(t *testing.T, username, password string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
	authorized := &atomic.Int32{}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != want {
			w.Header().Set("Proxy-Authenticate", `Basic realm="katana-test"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		authorized.Add(1)
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		outReq.Header = r.Header.Clone()
		outReq.Header.Del("Proxy-Authorization")
		outReq.Header.Del("Proxy-Connection")
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxy.Close)
	return proxy, authorized
}

// TestHybridAuthenticatesToUpstreamProxy: a -proxy URL with credentials must
// authenticate the browser to the proxy. Chrome ignores userinfo in
// --proxy-server, so without answering the Fetch auth challenge every
// navigation ends at the proxy's 407 and the crawl reports nothing.
func TestHybridAuthenticatesToUpstreamProxy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>PROXY-AUTH-TARGET-OK</body></html>`))
	}))
	defer target.Close()

	proxy, authorized := newAuthProxy(t, "testuser", "testpass")

	sink := &resultSink{}
	opts := hookTestOptions(sink.add)
	opts.Proxy = "http://testuser:testpass@" + strings.TrimPrefix(proxy.URL, "http://")
	options, err := types.NewCrawlerOptions(opts)
	require.NoError(t, err)
	defer func() { _ = options.Close() }()

	crawler, err := New(options)
	require.NoError(t, err)
	defer func() { _ = crawler.Close() }()

	require.NoError(t, crawler.Crawl(target.URL))

	res, ok := sink.forURL(target.URL)
	require.True(t, ok, "no result reported for the seed URL")
	require.NotNil(t, res.Response, "result has no response")
	require.Contains(t, res.Response.Body, "PROXY-AUTH-TARGET-OK",
		"target body missing: the proxied navigation did not reach the target")
	require.Positive(t, authorized.Load(), "proxy never saw an authorized request")
}
