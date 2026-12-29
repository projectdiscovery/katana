package common

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/fastdialer/fastdialer/ja3/impersonate"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
	proxyutil "github.com/projectdiscovery/utils/proxy"
)

type RedirectCallback func(resp *http.Response, depth int)

// hostHeaderTransport adds the -host-header values to each request as it is
// sent. Set on the request instead, they would be copied to the target of a
// redirect, which may be another host.
type hostHeaderTransport struct {
	base        http.RoundTripper
	hostHeaders utils.HostHeaders
}

// CloseIdleConnections reaches the wrapped transport, which http.Client only
// does for a transport that has the method.
func (t *hostHeaderTransport) CloseIdleConnections() {
	if closer, ok := t.base.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

func (t *hostHeaderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	headers := t.hostHeaders.For(req.URL.String())
	if len(headers) == 0 {
		return t.base.RoundTrip(req)
	}
	req = req.Clone(req.Context())
	skipCredentials := suppressJarCookies(req.Context())
	for name, value := range headers {
		if skipCredentials && isRedirectCredential(name) {
			continue
		}
		req.Header.Set(name, utils.MergeHeaderValue(name, req.Header.Get(name), value))
		// net/http only honors a Host override on req.Host
		if strings.EqualFold(name, "Host") {
			req.Host = value
		}
	}
	return t.base.RoundTrip(req)
}

// redirectCredentials are the headers net/http does not forward to another host
// on a redirect, listed here because this client decides the destination of a
// hop after net/http has made that decision.
var redirectCredentials = []string{"Authorization", "Www-Authenticate", "Cookie", "Cookie2", "Proxy-Authorization"}

func isRedirectCredential(name string) bool {
	for _, cred := range redirectCredentials {
		if strings.EqualFold(name, cred) {
			return true
		}
	}
	return false
}

func hasRequestBody(req *http.Request) bool {
	return (req.Body != nil && req.Body != http.NoBody && req.ContentLength != 0) || req.ContentLength > 0
}

func isDowngraded(target *url.URL, via []*http.Request) bool {
	if target == nil || strings.EqualFold(target.Scheme, "https") {
		return false
	}
	for _, hop := range via {
		if hop.URL != nil && strings.EqualFold(hop.URL.Scheme, "https") {
			return true
		}
	}
	return false
}

// chainLostCredentials reports whether a hop of the chain is missing a
// credential the first request carried, which is how net/http says it stopped
// forwarding that credential.
func chainLostCredentials(via []*http.Request) bool {
	if len(via) < 2 {
		return false
	}
	for _, hop := range via[1:] {
		for _, name := range redirectCredentials {
			if via[0].Header.Get(name) != "" && hop.Header.Get(name) == "" {
				return true
			}
		}
	}
	return false
}

// sameChainHostname reports whether every hop of the chain names the same host
// as u.
func sameChainHostname(via []*http.Request, u *url.URL) bool {
	for _, hop := range via {
		if !sameHostname(hop.URL, u) {
			return false
		}
	}
	return true
}

// sameHostname reports whether two URLs name the same host. An address is
// compared as an address: net/http resolves a hop against the host as it was
// written, and the canonical form of an IPv6 literal is compressed, so the two
// spellings of one address are one host.
func sameHostname(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	left, right := a.Hostname(), b.Hostname()
	if addr, err := netip.ParseAddr(left); err == nil {
		other, otherErr := netip.ParseAddr(right)
		return otherErr == nil && addr == other
	}
	return strings.EqualFold(left, right)
}

type ScopeValidator func(u *url.URL) bool

// PageBudget is asked before the client follows a redirect. Returning false
// stops the hop: the redirect response is handed back as it is, so its Location
// is still discovered and goes through the scope check like any other link.
type PageBudget func() bool

// BuildHttpClient builds a http client based on a profile
func BuildHttpClient(dialer *fastdialer.Dialer, options *types.Options, redirectCallback RedirectCallback, pageBudget PageBudget, scopeValidator ...ScopeValidator) (*retryablehttp.Client, *fastdialer.Dialer, error) {
	// Single Host
	retryablehttpOptions := retryablehttp.DefaultOptionsSingle
	retryablehttpOptions.RetryMax = options.Retries
	// set before the client is built: NewWithHTTPClient copies the options, so
	// a Backoff assigned to the client afterwards would never be used
	retryablehttpOptions.Backoff = retryAfterBackoff
	// the client built from these options takes its timeout from them, so the
	// -timeout value has to be set here as well as on the http.Client
	if options.Timeout > 0 {
		retryablehttpOptions.Timeout = time.Duration(options.Timeout) * time.Second
	}
	transport := &http.Transport{
		DialContext: dialer.Dial,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if options.TlsImpersonate {
				return dialer.DialTLSWithConfigImpersonate(ctx, network, addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, impersonate.Random, nil)
			}
			return dialer.DialTLS(ctx, network, addr)
		},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		MaxConnsPerHost:     100,
		TLSClientConfig: &tls.Config{
			Renegotiation:      tls.RenegotiateOnceAsClient,
			InsecureSkipVerify: true,
		},
		DisableKeepAlives: false,
	}

	// a dial or TLS handshake error means the request was never sent: the
	// dialer drops the *net.OpError that says so, so the error is marked here
	dial, dialTLS := transport.DialContext, transport.DialTLSContext
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		return conn, markDialError(err)
	}
	transport.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialTLS(ctx, network, addr)
		return conn, markDialError(err)
	}

	// Attempts to overwrite the dial function with the socks proxied version
	if proxyURL, err := url.Parse(options.Proxy); options.Proxy != "" && err == nil {
		if ok, err := proxyutil.IsBurp(options.Proxy); err == nil && ok {
			transport.TLSClientConfig.MaxVersion = tls.VersionTLS12
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}

	client := retryablehttp.NewWithHTTPClient(&http.Client{
		Transport: transport,
		Timeout:   time.Duration(options.Timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if options.DisableRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) == 10 {
				return errkit.New("stopped after 10 redirects")
			}
			// The hop is resolved from the Location the way a page's own
			// reference is resolved, and the request is made for that URL: net/http
			// has already resolved it, and its resolution drops a literal ".." with
			// the segment before it, so "%2e%2e/../x" would reach the wrong page.
			// The URL the client asks for is then the URL the crawl records.
			if req.Response != nil && len(via) > 0 && via[len(via)-1].URL != nil {
				if location := req.Response.Header.Get("Location"); location != "" {
					if resolved := navigation.ResolveReference(via[len(via)-1].URL, location); resolved != "" {
						if parsed, err := url.Parse(resolved); err == nil {
							// net/http decided which headers this hop carries from
							// the host it read the Location as, and it keeps them
							// for a subdomain of the host that sent the page. Only
							// a host this rewrite changed loses the credentials: a
							// Location that reads as a path can name another host
							// once its backslash is read as a slash, and the
							// credentials of the page that redirected are not sent
							// there.
							resolvedURL := req.URL
							req.URL = parsed
							if chainLostCredentials(via) {
								// net/http re-derives the headers of every hop from
								// the first request, so a hop whose host it reads
								// as the initial one carries the credentials again
								// although an earlier hop of the chain lost them.
								// Once the chain lost them, it stays without them.
								for _, name := range redirectCredentials {
									req.Header.Del(name)
								}
							} else if sameChainHostname(via, parsed) {
								// net/http reads a Location without a host as a
								// different host and drops the credentials, and the
								// hop is then written back to the host that sent the
								// page: when the whole chain stayed on one host, the
								// credentials of the first request are put back
								for _, name := range redirectCredentials {
									if req.Header.Get(name) == "" {
										if value := via[0].Header.Get(name); value != "" {
											req.Header.Set(name, value)
										}
									}
								}
							} else if !sameHostname(resolvedURL, parsed) {
								for _, name := range redirectCredentials {
									req.Header.Del(name)
								}
							}
						}
					}
				}
			}
			// This runs after the restore above, which can put via[0]'s
			// credentials back. Once the chain has been on HTTPS, a plain-text hop
			// carries neither those credentials, Location userinfo, nor the jar's
			// cookies, and a hop that still carries a request body (such as
			// 307/308) is refused rather than replayed in the clear.
			if isDowngraded(req.URL, via) {
				if hasRequestBody(req) {
					return http.ErrUseLastResponse
				}
				withSuppressJarCookies(req)
				for _, name := range redirectCredentials {
					req.Header.Del(name)
				}
				req.URL.User = nil
			}
			// A redirect to a host that is out of scope is not followed: the
			// request would reach a host the user excluded, and its body would
			// be reported as the page of the in-scope URL. The redirect response
			// is returned as it is, so its Location is still discovered and
			// goes through the scope check like any other link.
			if len(scopeValidator) > 0 && scopeValidator[0] != nil && !scopeValidator[0](req.URL) {
				return http.ErrUseLastResponse
			}
			// The hop is fetched inside this visit, so it has to fit the page
			// budget before the client asks for it. Spending the budget here,
			// rather than on the response afterwards, stops the visit that
			// redirects from fetching a page past -mdp, and keeps the charge
			// when the content filters later drop the response.
			if pageBudget != nil && !pageBudget() {
				return http.ErrUseLastResponse
			}
			// the original request was already sent, so a failure before this
			// hop's request reaches the server must not replay a submission
			markRequestRedirected(req.Context())
			depth, ok := req.Context().Value(navigation.Depth{}).(int)
			if !ok {
				depth = 2
			}
			if redirectCallback != nil {
				redirectCallback(req.Response, depth)
			}
			return nil
		},
	}, retryablehttpOptions)
	// a transient status is retried while -retry allows it, waiting what the
	// server asked for in Retry-After
	client.CheckRetry = transientRetryPolicy(pageBudget != nil)
	// the retries run out on a response the server did send: hand that last
	// response back so the crawl reports the URL with its status, instead of an
	// error that carries no status at all
	client.ErrorHandler = retryExhaustedHandler
	// wrapped once the client is built: retryablehttp derives its HTTP/2
	// client from a concrete *http.Transport only.
	// A parse error is reported where the crawl options are validated.
	if hostHeaders, _ := utils.ParseHostHeaders(options.HostHeaders); len(hostHeaders) > 0 {
		for _, c := range []*http.Client{client.HTTPClient, client.HTTPClient2} {
			if c != nil {
				c.Transport = &hostHeaderTransport{base: c.Transport, hostHeaders: hostHeaders}
			}
		}
	}
	return client, dialer, nil
}
