package common

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	httputil "github.com/projectdiscovery/utils/http"
	"github.com/stretchr/testify/require"
)

func TestRedirect_CustomHeaders_KeptInScope(t *testing.T) {
	var targetReceivedKey string

	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, ts.URL+"/target", http.StatusFound)
			return
		}
		targetReceivedKey = r.Header.Get("X-Api-Key")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)

	options := &types.Options{
		Timeout:       5,
		CustomHeaders: []string{"X-Api-Key: my-secret-key"},
	}

	// Scope validator that considers the server in-scope
	scopeValidator := func(u *url.URL) bool {
		return true
	}

	client, _, err := BuildHttpClient(dialer, options, nil, nil, scopeValidator)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", ts.URL+"/redirect", nil)
	require.NoError(t, err)
	req.Header.Set("X-Api-Key", "my-secret-key")

	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, "my-secret-key", targetReceivedKey, "in-scope redirect should keep custom headers")
}

func TestRedirect_OutOfScope_NotFollowed(t *testing.T) {
	var targetHits atomic.Int32

	// Target server (out-of-scope)
	targetServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("target ok"))
	}))
	defer targetServer.Close()

	// Initial server redirects to out-of-scope target
	initialServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetServer.URL, http.StatusFound)
	}))
	defer initialServer.Close()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)

	options := &types.Options{
		Timeout:       5,
		CustomHeaders: []string{"X-Api-Key: my-secret-key", "Cookie: session=secret123"},
	}

	initialHost := strings.TrimPrefix(initialServer.URL, "http://")

	// Scope validator that only allows initial server host:port, marking targetServer out-of-scope
	scopeValidator := func(u *url.URL) bool {
		return strings.EqualFold(u.Host, initialHost)
	}

	var callbacks atomic.Int32
	client, _, err := BuildHttpClient(dialer, options, func(*http.Response, int) { callbacks.Add(1) }, nil, scopeValidator)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", initialServer.URL, nil)
	require.NoError(t, err)
	req.Header.Set("X-Api-Key", "my-secret-key")
	req.Header.Set("Cookie", "session=secret123")

	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Zero(t, targetHits.Load(), "an out-of-scope redirect must not reach the target")
	require.Equal(t, http.StatusFound, resp.StatusCode, "the redirect response is returned as it is")
	require.Equal(t, targetServer.URL, resp.Header.Get("Location"), "the Location stays available for discovery")
	require.Zero(t, callbacks.Load(), "the returned redirect is parsed once, as the response, not as a followed hop")
}

func TestRedirect_InScopeChain_StillFollowed(t *testing.T) {
	var final atomic.Int32
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			http.Redirect(w, r, ts.URL+"/b", http.StatusFound)
		case "/b":
			http.Redirect(w, r, ts.URL+"/c", http.StatusFound)
		default:
			final.Add(1)
			_, _ = w.Write([]byte("done"))
		}
	}))
	defer ts.Close()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)

	var callbacks atomic.Int32
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, func(*http.Response, int) { callbacks.Add(1) }, nil,
		func(*url.URL) bool { return true })
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", ts.URL+"/a", nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.EqualValues(t, 1, final.Load())
	require.EqualValues(t, 2, callbacks.Load(), "each followed hop is reported to the callback")
}

func TestRedirect_NoScopeValidator_Followed(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) }))
	defer target.Close()
	initial := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer initial.Close()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil)
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest("GET", initial.URL, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode, "without a scope check (-ns) redirects are followed")
}

// a Location that reads as a path but names another host once its backslash is
// read as a slash does not carry the credentials of the page that redirected
func TestRedirectDropsCredentialsWhenTheResolvedHostChanges(t *testing.T) {
	var seen atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			seen.Store(true)
		}
		_, _ = w.Write([]byte("other"))
	}))
	defer other.Close()
	// the same listener under another name, so the resolved hop names another
	// host: the hostname is what the credentials policy is decided on. The name
	// is dialled to the listener rather than resolved, so the test does not
	// depend on the machine resolving it.
	otherHost := "other.test:" + strings.TrimPrefix(other.URL, "http://127.0.0.1:")

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, `/\`+otherHost+"/x", http.StatusFound)
	}))
	defer origin.Close()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil, nil)
	require.NoError(t, err)
	client.HTTPClient.Transport = dialHostTo(other.Listener.Addr().String(), "other.test")
	req, err := retryablehttp.NewRequest(http.MethodGet, origin.URL+"/start", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "session=1")
	resp, err := client.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	require.False(t, seen.Load(), "credentials reached another host")
}

// a redirect that stays on the host net/http resolved the Location to keeps the
// credentials: net/http forwards them to a subdomain of the host that sent the
// page, and this client only drops them for a host its own resolution changed
func TestRedirectKeepsCredentialsOnTheHostNetHttpChose(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, client.HTTPClient.CheckRedirect)

	via := []*http.Request{{URL: mustParseURL(t, "https://example.com/start")}}
	req := &http.Request{
		URL:    mustParseURL(t, "https://www.example.com/landing"),
		Header: http.Header{},
		Response: &http.Response{Header: http.Header{
			"Location": []string{"https://www.example.com/landing"},
		}},
	}
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "session=1")

	require.NoError(t, client.HTTPClient.CheckRedirect(req, via))
	require.Equal(t, "Bearer secret", req.Header.Get("Authorization"))
	require.Equal(t, "session=1", req.Header.Get("Cookie"))
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	return parsed
}

// dialHostTo sends the connections of the given hostnames to addr and leaves
// every other connection to the resolver. A test that needs two hostnames on one
// listener does not then depend on the machine resolving either name.
func dialHostTo(addr string, hosts ...string) *http.Transport {
	return &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(address)
			if err == nil {
				for _, want := range hosts {
					if strings.EqualFold(host, want) {
						return (&net.Dialer{}).DialContext(ctx, network, addr)
					}
				}
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	}
}

// an ordinary apex-to-www redirect is not a host change this client made: net/http
// forwards the credentials to a subdomain of the host that sent the page, and the
// hop keeps them. Dropping them fetched the landing page logged out.
func TestRedirectKeepsCredentialsOnAnApexToWwwRedirect(t *testing.T) {
	var gotAuth, gotCookie, gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			w.Header().Set("Location", "http://www.example.test/landing")
			w.WriteHeader(http.StatusMovedPermanently)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		gotPath = r.URL.Path
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil, func(*url.URL) bool { return true })
	require.NoError(t, err)
	client.HTTPClient.Transport = dialHostTo(server.Listener.Addr().String(), "example.test", "www.example.test")

	req, err := retryablehttp.NewRequest(http.MethodGet, "http://example.test/start", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer X")
	req.Header.Set("Cookie", "session=abc")

	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, "/landing", gotPath, "the redirect was not followed")
	require.Equal(t, "Bearer X", gotAuth, "the apex-to-www hop lost its Authorization header")
	require.Equal(t, "session=abc", gotCookie, "the apex-to-www hop lost its Cookie header")
}

// the same address written in two forms is one host: an uncompressed IPv6 seed
// keeps its credentials on a hop the canonical form compresses
func TestRedirectKeepsCredentialsAcrossAnIPv6Spelling(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil, nil)
	require.NoError(t, err)

	via := []*http.Request{{URL: mustParseURL(t, "http://[2001:db8:0:0:0:0:0:1]:8080/")}}
	req := &http.Request{
		URL:      mustParseURL(t, "http://[2001:db8:0:0:0:0:0:1]:8080/home"),
		Header:   http.Header{},
		Response: &http.Response{Header: http.Header{"Location": []string{"/home"}}},
	}
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "session=1")

	require.NoError(t, client.HTTPClient.CheckRedirect(req, via))
	require.Equal(t, "Bearer secret", req.Header.Get("Authorization"))
	require.Equal(t, "session=1", req.Header.Get("Cookie"))
}

// a Location net/http reads as having no host, such as https:/account, is read
// back to the host that sent the page, and the credentials of that page are
// still sent there
func TestRedirectRestoresCredentialsWhenTheChainStayedOnOneHost(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil, nil)
	require.NoError(t, err)

	first := &http.Request{URL: mustParseURL(t, "https://example.com/start"), Header: http.Header{}}
	first.Header.Set("Authorization", "Bearer secret")
	first.Header.Set("Cookie", "session=1")
	// net/http dropped the credentials when it read the Location as a URL with
	// no host, so the hop carries none of them
	req := &http.Request{
		URL:      mustParseURL(t, "https:/account"),
		Header:   http.Header{},
		Response: &http.Response{Header: http.Header{"Location": []string{"https:/account"}}},
	}

	require.NoError(t, client.HTTPClient.CheckRedirect(req, []*http.Request{first}))
	require.Equal(t, "https://example.com/account", req.URL.String())
	require.Equal(t, "Bearer secret", req.Header.Get("Authorization"))
	require.Equal(t, "session=1", req.Header.Get("Cookie"))

	// net/http keeps stripping for the rest of the chain, so the next hop on
	// the same host is restored the same way
	next := &http.Request{
		URL:      mustParseURL(t, "https://example.com/account/home"),
		Header:   http.Header{},
		Response: &http.Response{Header: http.Header{"Location": []string{"/account/home"}}},
	}
	require.NoError(t, client.HTTPClient.CheckRedirect(next, []*http.Request{first, req}))
	require.Equal(t, "https://example.com/account/home", next.URL.String())
	require.Equal(t, "Bearer secret", next.Header.Get("Authorization"))
	require.Equal(t, "session=1", next.Header.Get("Cookie"))
}

// once a chain has lost its credentials it does not get them back: net/http
// re-derives each hop's headers from the first request, so a hop on a host it
// reads as the initial one would carry them again although the first hop lost
// them on the way to another host
func TestRedirectDoesNotRestoreCredentialsTheChainLost(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil, nil)
	require.NoError(t, err)

	via := []*http.Request{
		{URL: mustParseURL(t, "https://example.test/start"), Header: http.Header{}},
		{URL: mustParseURL(t, "https://sub.example.test/one"), Header: http.Header{}},
	}
	via[0].Header.Set("Authorization", "Bearer secret")
	via[0].Header.Set("Cookie", "session=1")

	req := &http.Request{
		URL:    mustParseURL(t, "https://sub.example.test/two"),
		Header: http.Header{},
		Response: &http.Response{Header: http.Header{
			"Location": []string{"https://sub.example.test/two"},
		}},
	}
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "session=1")

	require.NoError(t, client.HTTPClient.CheckRedirect(req, via))
	require.Empty(t, req.Header.Get("Authorization"), "a credential the chain lost was put back")
	require.Empty(t, req.Header.Get("Cookie"), "a cookie the chain lost was put back")
}

func TestRedirectDropsCredentialsOnHTTPSDowngrade(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, client.HTTPClient.CheckRedirect)

	makeReq := func(raw string) *http.Request {
		r := &http.Request{
			URL:    mustParseURL(t, raw),
			Header: http.Header{},
			Response: &http.Response{Header: http.Header{
				"Location": []string{raw},
			}},
		}
		r.Header.Set("Authorization", "Bearer secret")
		r.Header.Set("Cookie", "session=1")
		r.Header.Set("Proxy-Authorization", "Basic c2VjcmV0")
		return r
	}

	t.Run("same-host https to http strips credentials", func(t *testing.T) {
		via := []*http.Request{{URL: mustParseURL(t, "https://example.com/start")}}
		req := makeReq("http://example.com/landing")
		require.NoError(t, client.HTTPClient.CheckRedirect(req, via))
		require.Empty(t, req.Header.Get("Authorization"))
		require.Empty(t, req.Header.Get("Cookie"))
		require.Empty(t, req.Header.Get("Proxy-Authorization"))
	})

	t.Run("subdomain https to http strips credentials", func(t *testing.T) {
		via := []*http.Request{{URL: mustParseURL(t, "https://example.com/start")}}
		req := makeReq("http://www.example.com/landing")
		require.NoError(t, client.HTTPClient.CheckRedirect(req, via))
		require.Empty(t, req.Header.Get("Authorization"))
		require.Empty(t, req.Header.Get("Cookie"))
	})

	t.Run("downgrade after upgrade hop strips credentials", func(t *testing.T) {
		via := []*http.Request{
			{URL: mustParseURL(t, "http://example.com/start")},
			{URL: mustParseURL(t, "https://example.com/mid")},
		}
		req := makeReq("http://example.com/end")
		require.NoError(t, client.HTTPClient.CheckRedirect(req, via))
		require.Empty(t, req.Header.Get("Authorization"))
		require.Empty(t, req.Header.Get("Cookie"))
	})

	t.Run("four-hop http-https-http-http strips credentials", func(t *testing.T) {
		via := []*http.Request{
			{URL: mustParseURL(t, "http://example.com/start")},
			{URL: mustParseURL(t, "https://example.com/mid")},
			{URL: mustParseURL(t, "http://example.com/plain1")},
		}
		req := makeReq("http://example.com/plain2")
		require.NoError(t, client.HTTPClient.CheckRedirect(req, via))
		require.Empty(t, req.Header.Get("Authorization"))
		require.Empty(t, req.Header.Get("Cookie"))
		require.Empty(t, req.Header.Get("Proxy-Authorization"))
	})

	t.Run("downgraded hop suppresses jar cookies without clearing jar", func(t *testing.T) {
		jar, err := httputil.NewCookieJar()
		require.NoError(t, err)
		httpsURL := mustParseURL(t, "https://example.com/start")
		jar.SetCookies(httpsURL, []*http.Cookie{{Name: "session", Value: "from-jar"}})

		var sentCookie string
		tr := newCookieTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			sentCookie = r.Header.Get("Cookie")
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: make(http.Header)}, nil
		}), jar)

		// Explicit cookie plus same-name jar cookie on a downgraded HTTP hop: neither must be sent.
		via := []*http.Request{{URL: httpsURL}}
		req := makeReq("http://example.com/landing")
		req.Header.Set("Cookie", "session=from-header")
		require.NoError(t, client.HTTPClient.CheckRedirect(req, via))
		resp, err := tr.RoundTrip(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Empty(t, sentCookie, "jar cookie must not be injected on downgraded HTTP hop")

		// Subsequent HTTPS request still receives the cookie from the untouched jar.
		httpsReq, err := http.NewRequest(http.MethodGet, "https://example.com/next", nil)
		require.NoError(t, err)
		resp, err = tr.RoundTrip(httpsReq)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, "session=from-jar", sentCookie)
	})

	t.Run("https-http-fragment-only strips credentials and suppresses jar", func(t *testing.T) {
		jar, err := httputil.NewCookieJar()
		require.NoError(t, err)
		httpsURL := mustParseURL(t, "https://example.com/start")
		jar.SetCookies(httpsURL, []*http.Cookie{{Name: "session", Value: "from-jar"}})

		var sentCookie string
		tr := newCookieTransport(roundTripFunc(func(r *http.Request) (*http.Response, error) {
			sentCookie = r.Header.Get("Cookie")
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Header: make(http.Header)}, nil
		}), jar)

		via := []*http.Request{
			{URL: httpsURL},
			{URL: mustParseURL(t, "http://example.com/plain")},
		}
		req := &http.Request{
			URL:    mustParseURL(t, "http://example.com/plain#again"),
			Header: http.Header{},
			Response: &http.Response{Header: http.Header{
				"Location": []string{"#again"},
			}},
		}
		req.Header.Set("Authorization", "Bearer secret")
		req.Header.Set("Cookie", "session=from-header")
		require.NoError(t, client.HTTPClient.CheckRedirect(req, via))
		require.Empty(t, req.Header.Get("Authorization"))
		require.Empty(t, req.Header.Get("Cookie"))
		resp, err := tr.RoundTrip(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Empty(t, sentCookie)
	})

	t.Run("http to https upgrade keeps credentials", func(t *testing.T) {
		via := []*http.Request{{URL: mustParseURL(t, "http://example.com/start")}}
		req := makeReq("https://example.com/landing")
		require.NoError(t, client.HTTPClient.CheckRedirect(req, via))
		require.Equal(t, "Bearer secret", req.Header.Get("Authorization"))
		require.Equal(t, "session=1", req.Header.Get("Cookie"))
	})
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestRedirectChainStripsCredentialsOnHTTPSDowngrade(t *testing.T) {
	runChain := func(t *testing.T, hostHeaders []string, reqHeaders map[string]string) (httpsHdr, httpHdr http.Header) {
		t.Helper()
		var httpHit atomic.Bool
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpHit.Store(true)
			httpHdr = r.Header.Clone()
			w.WriteHeader(http.StatusOK)
		}))
		defer plain.Close()

		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpsHdr = r.Header.Clone()
			http.Redirect(w, r, plain.URL+"/landing", http.StatusFound)
		}))
		defer tlsSrv.Close()

		dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
		require.NoError(t, err)
		client, _, err := BuildHttpClient(dialer, &types.Options{
			Timeout:     5,
			HostHeaders: hostHeaders,
		}, nil, nil, nil)
		require.NoError(t, err)

		req, err := retryablehttp.NewRequestWithContext(context.Background(), http.MethodGet, tlsSrv.URL+"/start", nil)
		require.NoError(t, err)
		for k, v := range reqHeaders {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.True(t, httpHit.Load(), "expected client to follow redirect to plain HTTP server")
		return httpsHdr, httpHdr
	}

	t.Run("request_level", func(t *testing.T) {
		httpsHdr, httpHdr := runChain(t, nil, map[string]string{
			"Authorization": "Bearer req-secret",
			"Cookie":        "req_sess=1",
		})
		require.Equal(t, "Bearer req-secret", httpsHdr.Get("Authorization"))
		require.Equal(t, "req_sess=1", httpsHdr.Get("Cookie"))
		require.Empty(t, httpHdr.Get("Authorization"), "Authorization leaked on HTTPS-to-HTTP downgrade")
		require.Empty(t, httpHdr.Get("Cookie"), "Cookie leaked on HTTPS-to-HTTP downgrade")
	})

	t.Run("host_headers", func(t *testing.T) {
		httpsHdr, httpHdr := runChain(t, []string{
			"127.0.0.1=Authorization: Bearer host-secret",
			"127.0.0.1=Cookie: host_sess=1",
			"127.0.0.1=X-Tenant: acme",
		}, nil)
		require.Equal(t, "Bearer host-secret", httpsHdr.Get("Authorization"))
		require.Equal(t, "host_sess=1", httpsHdr.Get("Cookie"))
		require.Equal(t, "acme", httpsHdr.Get("X-Tenant"))
		require.Empty(t, httpHdr.Get("Authorization"), "host-header Authorization leaked on HTTPS-to-HTTP downgrade")
		require.Empty(t, httpHdr.Get("Cookie"), "host-header Cookie leaked on HTTPS-to-HTTP downgrade")
		require.Equal(t, "acme", httpHdr.Get("X-Tenant"), "non-credential host header should still be sent")
	})
}

func TestRedirectDowngradeBlocksBodyAndLocationUserinfo(t *testing.T) {
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		name := http.StatusText(code)
		t.Run(strings.ReplaceAll(strings.ToLower(name), " ", "_")+"_body_refused", func(t *testing.T) {
			var httpHit atomic.Bool
			var leakedBody string
			plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				httpHit.Store(true)
				b, _ := io.ReadAll(r.Body)
				leakedBody = string(b)
				w.WriteHeader(http.StatusOK)
			}))
			defer plain.Close()

			tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, plain.URL+"/landing", code)
			}))
			defer tlsSrv.Close()

			dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
			require.NoError(t, err)
			client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil, nil)
			require.NoError(t, err)

			req, err := retryablehttp.NewRequestWithContext(context.Background(), http.MethodPost, tlsSrv.URL+"/login", strings.NewReader("user=a&password=hunter2"))
			require.NoError(t, err)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Authorization", "Bearer req-secret")

			resp, err := client.Do(req)
			require.NoError(t, err)
			_ = resp.Body.Close()
			require.Equal(t, code, resp.StatusCode)
			require.False(t, httpHit.Load(), "downgraded %d leaked body %q to plain HTTP", code, leakedBody)
		})
	}

	t.Run("302_post_converted_to_get_follows_without_creds", func(t *testing.T) {
		var httpHit atomic.Bool
		var httpMethod, httpAuth, httpBody string
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpHit.Store(true)
			httpMethod = r.Method
			httpAuth = r.Header.Get("Authorization")
			b, _ := io.ReadAll(r.Body)
			httpBody = string(b)
			w.WriteHeader(http.StatusOK)
		}))
		defer plain.Close()

		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, plain.URL+"/landing", http.StatusFound)
		}))
		defer tlsSrv.Close()

		dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
		require.NoError(t, err)
		client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil, nil)
		require.NoError(t, err)

		req, err := retryablehttp.NewRequestWithContext(context.Background(), http.MethodPost, tlsSrv.URL+"/login", strings.NewReader("user=a&password=hunter2"))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer req-secret")

		resp, err := client.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
		require.True(t, httpHit.Load())
		require.Equal(t, http.MethodGet, httpMethod)
		require.Empty(t, httpAuth)
		require.Empty(t, httpBody)
	})

	t.Run("location_userinfo_stripped", func(t *testing.T) {
		var httpHit atomic.Bool
		var httpAuth string
		plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpHit.Store(true)
			httpAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusOK)
		}))
		defer plain.Close()

		u, err := url.Parse(plain.URL + "/landing")
		require.NoError(t, err)
		u.User = url.UserPassword("locuser", "locpass")

		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, u.String(), http.StatusFound)
		}))
		defer tlsSrv.Close()

		dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
		require.NoError(t, err)
		client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil, nil)
		require.NoError(t, err)

		req, err := retryablehttp.NewRequestWithContext(context.Background(), http.MethodGet, tlsSrv.URL+"/start", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer req-secret")

		resp, err := client.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.True(t, httpHit.Load())
		require.Empty(t, httpAuth, "Location userinfo leaked Authorization over plain HTTP")
	})
}
