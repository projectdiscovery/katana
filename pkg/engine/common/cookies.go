package common

import (
	"context"
	"net/http"
	"sync"

	"github.com/projectdiscovery/retryablehttp-go"
	httputil "github.com/projectdiscovery/utils/http"
)

type sentCookiesKey struct{}

type suppressJarCookiesKey struct{}

func withSuppressJarCookies(req *http.Request) {
	*req = *req.WithContext(context.WithValue(req.Context(), suppressJarCookiesKey{}, true))
}

func suppressJarCookies(ctx context.Context) bool {
	suppress, _ := ctx.Value(suppressJarCookiesKey{}).(bool)
	return suppress
}

type sentCookiesRecorder struct {
	mu        sync.Mutex
	targetURL string
	cookies   []string
}

func (r *sentCookiesRecorder) record(reqURL string, values []string) {
	if r.targetURL != "" && reqURL != r.targetURL {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(values) == 0 {
		r.cookies = nil
		return
	}
	r.cookies = append(r.cookies[:0], values...)
}

// WithSentCookies attaches a recorder to ctx so cookieTransport captures the
// Cookie header values sent on the wire for targetURL without mutating the
// caller's reusable request.
func WithSentCookies(ctx context.Context, targetURL string) (context.Context, func() []string) {
	rec := &sentCookiesRecorder{targetURL: targetURL}
	return context.WithValue(ctx, sentCookiesKey{}, rec), func() []string {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		if len(rec.cookies) == 0 {
			return nil
		}
		out := make([]string, len(rec.cookies))
		copy(out, rec.cookies)
		return out
	}
}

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
	// the cookies the jar adds go on a copy of the request, never on the one the
	// caller holds: the client retries that same request, and a redirect copies
	// its header onto the next hop. Writing them into the shared header would
	// make the next attempt read its own automatic cookies as explicit ones and
	// keep a session the jar has already rotated.
	outbound := req.Clone(req.Context())
	if !suppressJarCookies(req.Context()) {
		mergeCookies(outbound, t.jar.Cookies(req.URL))
	}
	if rec, ok := req.Context().Value(sentCookiesKey{}).(*sentCookiesRecorder); ok {
		var reqURL string
		if outbound.URL != nil {
			reqURL = outbound.URL.String()
		}
		rec.record(reqURL, outbound.Header.Values("Cookie"))
	}

	resp, err := t.base.RoundTrip(outbound)
	if resp != nil {
		if cookies := resp.Cookies(); len(cookies) > 0 {
			t.jar.SetCookies(req.URL, cookies)
		}
	}
	return resp, err
}

// mergeCookies adds the jar's cookies to a request without overriding the ones
// it already carries. A request is built with the cookies the user passed with
// -H, net/http copies that header onto the hops of a redirect, and those cookies
// are the user's: a server cookie of the same name does not replace one of them,
// which would drop the session the crawl was given.
//
// The jar's list is added as it comes, in its order and without collapsing two
// cookies of the same name that belong to different paths, because a server may
// read the first one. Any jar cookie whose name is already present on the
// request is skipped so user-supplied cookies win and nothing is sent twice.
func mergeCookies(req *http.Request, cookies []*http.Cookie) {
	if len(cookies) == 0 {
		return
	}
	existing := req.Cookies()
	byName := make(map[string]bool, len(existing))
	for _, cookie := range existing {
		byName[cookie.Name] = true
	}
	for _, cookie := range cookies {
		if byName[cookie.Name] {
			continue
		}
		req.AddCookie(cookie)
	}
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
