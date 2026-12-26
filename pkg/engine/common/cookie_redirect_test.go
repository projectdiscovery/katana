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
	client, _, err := BuildHttpClient(dialer, &types.Options{Retries: 0, Timeout: 10}, nil, nil, nil)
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

// A crawl that already has cookies keeps them on the redirect hop, and the
// cookie the redirect sets is added to them: net/http copies the first
// request's Cookie header onto the hop, so a transport that only filled an
// empty header would leave the hop with the stale set.
func TestCookieTransport_MergesIntoPopulatedJar(t *testing.T) {
	recorder := &cookieRecorder{seen: map[string]string{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path, r.Header.Get("Cookie"))
		switch r.URL.Path {
		case "/redir":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc", Path: "/"})
			w.Header().Set("Location", "/after")
			w.WriteHeader(http.StatusFound)
		case "/after":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, jar := cookieClient(t)
	jar.SetCookies(mustParse(t, server.URL), []*http.Cookie{{Name: "t", Value: "1", Path: "/"}})

	req, err := retryablehttp.NewRequest(http.MethodGet, server.URL+"/redir", nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "t", Value: "1"})
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	hop := recorder.get("/after")
	require.Contains(t, hop, "t=1", "the cookie the crawl already had must survive the hop")
	require.Contains(t, hop, "session=abc", "the cookie the redirect set must reach the hop")
	require.Equal(t, 1, strings.Count(hop, "t=1"), "no cookie is sent twice")
	require.Equal(t, 1, strings.Count(hop, "session=abc"))
}

// The hop carries the jar as it is at that moment: a cookie the redirect
// replaced is the value that reaches the hop, not the one the request started
// with.
func TestCookieTransport_UsesUpdatedJarValue(t *testing.T) {
	recorder := &cookieRecorder{seen: map[string]string{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path, r.Header.Get("Cookie"))
		if r.URL.Path == "/redir" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "new", Path: "/"})
			w.Header().Set("Location", "/after")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, jar := cookieClient(t)
	jar.SetCookies(mustParse(t, server.URL), []*http.Cookie{{Name: "session", Value: "old", Path: "/"}})

	resp := get(t, client, server.URL+"/redir")
	defer func() { _ = resp.Body.Close() }()

	hop := recorder.get("/after")
	require.Equal(t, "session=new", hop, "the hop carries the cookie as the redirect left it")
}

// A cookie the user passed with -H wins over a server cookie of the same name:
// the crawl was handed that session on purpose, and letting the server replace
// it would drop the auth the crawl exists to use.
func TestCookieTransport_HeaderCookieWins(t *testing.T) {
	recorder := &cookieRecorder{seen: map[string]string{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path, r.Header.Get("Cookie"))
		if r.URL.Path == "/" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "anon", Path: "/"})
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, _ := cookieClient(t)
	req, err := retryablehttp.NewRequest(http.MethodGet, server.URL+"/", nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "session", Value: "user"})
	resp, err := client.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	// -H is applied to every request the crawl builds, not only the first one
	nextReq, err := retryablehttp.NewRequest(http.MethodGet, server.URL+"/page", nil)
	require.NoError(t, err)
	nextReq.AddCookie(&http.Cookie{Name: "session", Value: "user"})
	next, err := client.Do(nextReq)
	require.NoError(t, err)
	_ = next.Body.Close()

	got := recorder.get("/page")
	require.Equal(t, "session=user", got, "the cookie the user passed must not be replaced by the server's")
}

// Two cookies of the same name that belong to different paths are both sent, in
// the jar's order: a server may read the first one.
func TestCookieTransport_KeepsSameNameFromTwoPaths(t *testing.T) {
	recorder := &cookieRecorder{seen: map[string]string{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path, r.Header.Get("Cookie"))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, jar := cookieClient(t)
	jar.SetCookies(mustParse(t, server.URL), []*http.Cookie{
		{Name: "session", Value: "root", Path: "/"},
		{Name: "session", Value: "account", Path: "/account"},
	})

	resp := get(t, client, server.URL+"/account/page")
	_ = resp.Body.Close()

	got := recorder.get("/account/page")
	require.Contains(t, got, "session=account", "the more specific path must be sent")
	require.Contains(t, got, "session=root", "the root path must be sent too")
}

// A cookie that came from a header rather than the jar is kept: the transport
// adds the jar to the request, it does not replace what the user asked for.
func TestCookieTransport_KeepsHeaderCookies(t *testing.T) {
	recorder := &cookieRecorder{seen: map[string]string{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r.URL.Path, r.Header.Get("Cookie"))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	client, jar := cookieClient(t)
	jar.SetCookies(mustParse(t, server.URL), []*http.Cookie{{Name: "jar", Value: "1", Path: "/"}})

	req, err := retryablehttp.NewRequest(http.MethodGet, server.URL+"/page", nil)
	require.NoError(t, err)
	req.AddCookie(&http.Cookie{Name: "u", Value: "1"})
	resp, err := client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	got := recorder.get("/page")
	require.Contains(t, got, "u=1")
	require.Contains(t, got, "jar=1")
}

// A cookie set without a path on a redirect that changes directory is stored
// once, so the next request carries it once.
func TestCookieTransport_NoDuplicateAfterPathChange(t *testing.T) {
	var mu sync.Mutex
	var cookies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookies = append(cookies, r.Header.Get("Cookie"))
		mu.Unlock()
		switch r.URL.Path {
		case "/start":
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "abc"})
			w.Header().Set("Location", "/account/login")
			w.WriteHeader(http.StatusFound)
		case "/account/login":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	client, _ := cookieClient(t)
	resp := get(t, client, server.URL+"/start")
	_ = resp.Body.Close()
	next := get(t, client, server.URL+"/account/page")
	_ = next.Body.Close()

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, cookies, 3)
	require.Equal(t, "session=abc", cookies[2], "the cookie is sent once on the request after the chain")
}

// The client retries the same request, so the cookies the transport adds have to
// go on a copy of it: a retry after the jar rotated a cookie has to send the new
// one, not the value the first attempt wrote into the shared header.
func TestCookieTransport_RetriedRequestSeesTheRotatedCookie(t *testing.T) {
	var mu sync.Mutex
	var cookies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookies = append(cookies, r.Header.Get("Cookie"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	jar, err := httputil.NewCookieJar()
	require.NoError(t, err)
	parsed := mustParse(t, server.URL)
	jar.SetCookies(parsed, []*http.Cookie{{Name: "session", Value: "old", Path: "/"}})

	transport := newCookieTransport(http.DefaultTransport, jar)
	req, err := http.NewRequest(http.MethodGet, server.URL+"/page", nil)
	require.NoError(t, err)

	resp, err := transport.RoundTrip(req)
	require.NoError(t, err)
	_ = resp.Body.Close()

	// the server rotates the session before the client retries the same request
	jar.SetCookies(parsed, []*http.Cookie{{Name: "session", Value: "new", Path: "/"}})

	retry, err := transport.RoundTrip(req)
	require.NoError(t, err)
	_ = retry.Body.Close()

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, "session=old", cookies[0])
	require.Equal(t, "session=new", cookies[1], "the retry sends the cookie the jar holds now")
	require.Empty(t, req.Header.Get("Cookie"), "the caller's request is left as it was built")
}
