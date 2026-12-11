package common

import (
	"net/http"

	"github.com/projectdiscovery/retryablehttp-go"
	httputil "github.com/projectdiscovery/utils/http"
)

// cookieTransport applies the crawl's cookie jar to every request the client
// sends, the hops inside a redirect chain included, and stores the cookies of
// every response that comes back. net/http only hands the caller the response
// the chain ends on, so without this a Set-Cookie on a 302 never reaches the
// jar: a session handed out on a redirect is lost for the whole crawl.
//
// The jar is the crawl's own. httputil.CookieJar wraps net/http/cookiejar,
// which locks its state, so one jar shared by every worker is safe.
type cookieTransport struct {
	base http.RoundTripper
	jar  http.CookieJar
}

func newCookieTransport(base http.RoundTripper, jar http.CookieJar) *cookieTransport {
	return &cookieTransport{base: base, jar: jar}
}

func (t *cookieTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// a request that already carries cookies keeps them as they are: the crawl
	// sets the jar's cookies on the requests it builds itself, and sending the
	// same cookie twice is worse than not sending it
	if req.Header.Get("Cookie") == "" {
		for _, cookie := range t.jar.Cookies(req.URL) {
			req.AddCookie(cookie)
		}
	}
	resp, err := t.base.RoundTrip(req)
	if resp != nil {
		if cookies := resp.Cookies(); len(cookies) > 0 {
			t.jar.SetCookies(req.URL, cookies)
		}
	}
	return resp, err
}

// CloseIdleConnections passes the call through to the transport underneath.
// net/http only closes idle connections through a transport that offers this
// method, so a wrapper that hides it would keep the crawl's connections open.
func (t *cookieTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// applyCookieJar makes every request the client sends, the hops of a redirect
// chain included, read and write the crawl's cookie jar. The jar is taken as the
// concrete type: a nil *httputil.CookieJar held in an http.CookieJar interface
// is not nil, and calling it panics.
func applyCookieJar(client *retryablehttp.Client, jar *httputil.CookieJar) {
	if client == nil || jar == nil {
		return
	}
	var wrapped http.RoundTripper
	if client.HTTPClient != nil && client.HTTPClient.Transport != nil {
		wrapped = newCookieTransport(client.HTTPClient.Transport, jar)
		client.HTTPClient.Transport = wrapped
	}
	// the http/2 fallback client gets its own wrapper unless it shares the
	// transport that was just wrapped
	if client.HTTPClient2 != nil && client.HTTPClient2.Transport != nil && client.HTTPClient2.Transport != wrapped {
		client.HTTPClient2.Transport = newCookieTransport(client.HTTPClient2.Transport, jar)
	}
}
