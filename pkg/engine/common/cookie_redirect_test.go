package common

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	httputil "github.com/projectdiscovery/utils/http"
	"github.com/stretchr/testify/require"
)

type cookieRecorder struct {
	mu   sync.Mutex
	seen map[string]string
}

func (r *cookieRecorder) record(path, cookie string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen[path] = cookie
}

func (r *cookieRecorder) get(path string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.seen[path]
}

// sessionServer answers a redirect that sets a session cookie, the page the
// redirect leads to, and a page that only answers with that cookie.
func sessionServer(t *testing.T) (*httptest.Server, *cookieRecorder) {
	t.Helper()
	recorder := &cookieRecorder{seen: map[string]string{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path, r.Header.Get("Cookie"))
		switch r.URL.Path {
		case "/redir":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", Path: "/"})
			w.Header().Set("Location", "/after")
			w.WriteHeader(http.StatusFound)
		case "/after", "/needs":
			if !strings.Contains(r.Header.Get("Cookie"), "session=abc") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<html><body>ok</body></html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server, recorder
}

func cookieClient(t *testing.T) (*retryablehttp.Client, *httputil.CookieJar) {
	t.Helper()
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	jar, err := httputil.NewCookieJar()
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Retries: 0, Timeout: 10}, nil)
	require.NoError(t, err)
	applyCookieJar(client, jar)
	return client, jar
}

func get(t *testing.T, client *retryablehttp.Client, url string) *http.Response {
	t.Helper()
	req, err := retryablehttp.NewRequest(http.MethodGet, url, nil)
	require.NoError(t, err)
	resp, err := client.Do(req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	return resp
}

// A cookie set on a redirect is stored and sent on the hop the client follows:
// net/http never hands the 302 back, so the transport is the only place that
// can see it.
func TestCookieTransport_RedirectSetCookieIsSent(t *testing.T) {
	server, recorder := sessionServer(t)
	client, _ := cookieClient(t)

	resp := get(t, client, server.URL+"/redir")
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode, "the followed page must see the cookie the redirect set")
	require.Equal(t, "session=abc", recorder.get("/after"))
}

// The cookie is in the jar afterwards, so the rest of the crawl carries it.
func TestCookieTransport_StoredCookieCarriesOn(t *testing.T) {
	server, recorder := sessionServer(t)
	client, jar := cookieClient(t)

	resp := get(t, client, server.URL+"/redir")
	_ = resp.Body.Close()

	cookies := jar.Cookies(mustParse(t, server.URL))
	require.Len(t, cookies, 1, "the redirect's cookie must be in the jar")
	require.Equal(t, "session", cookies[0].Name)

	next := get(t, client, server.URL+"/needs")
	defer func() { _ = next.Body.Close() }()
	require.Equal(t, http.StatusOK, next.StatusCode)
	require.Equal(t, "session=abc", recorder.get("/needs"))
}

// A request that already carries the cookie is left alone: one cookie, once.
func TestCookieTransport_DoesNotDuplicateCookies(t *testing.T) {
	server, recorder := sessionServer(t)
	client, jar := cookieClient(t)

	jar.SetCookies(mustParse(t, server.URL), []*http.Cookie{{Name: "session", Value: "abc", Path: "/"}})

	req, err := retryablehttp.NewRequest(http.MethodGet, server.URL+"/needs", nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "session", Value: "abc"})
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, 1, strings.Count(recorder.get("/needs"), "session=abc"), "the cookie must be sent once, not twice")
}

// A crawl with no cookies sends no Cookie header, which is what it did before.
func TestCookieTransport_NoCookiesSendsNothing(t *testing.T) {
	server, recorder := sessionServer(t)
	client, _ := cookieClient(t)

	resp := get(t, client, server.URL+"/needs")
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.Empty(t, recorder.get("/needs"), "no cookie is invented for a request")
}

func mustParse(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	return parsed
}
