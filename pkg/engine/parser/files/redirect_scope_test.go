package files

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/katana/pkg/utils/scope"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A cross-origin redirect on the seed /robots.txt must not feed another
// origin's directives into the results. In-scope redirects (here the same
// host) keep working.
func TestRobotsTxtRedirectStaysInScope(t *testing.T) {
	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		_, _ = fmt.Fprintln(w, "User-agent: *\nDisallow: /secret-from-evil")
	}))
	defer evil.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/robots.txt", http.StatusFound)
	}))
	defer site.Close()
	siteHost := parseURLHost(t, site.URL)

	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	kf := New(client, "robotstxt", func(u *url.URL, root string) bool { return u.Host == siteHost })
	reqs, err := kf.Request(site.URL)
	require.NoError(t, err)
	for _, r := range reqs {
		require.NotContains(t, r.URL, "secret-from-evil", "an out-of-scope redirect must not leak another origin's directives")
	}
	require.Zero(t, evilHits.Load(), "an out-of-scope redirect target must not receive any request")
}

// The common example.com to www.example.com handoff on the seed /robots.txt
// stays within the default dn scope, so the redirect is followed and the
// directives of the redirected file are kept.
func TestRobotsTxtRedirectToSameDomainIsFollowed(t *testing.T) {
	var mu sync.Mutex
	var hosts []string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hosts = append(hosts, r.Host)
		mu.Unlock()
		if strings.HasPrefix(r.Host, "example.com") {
			_, port, _ := net.SplitHostPort(r.Host)
			http.Redirect(w, r, "http://www.example.com:"+port+"/robots.txt", http.StatusFound)
			return
		}
		_, _ = fmt.Fprintln(w, "User-agent: *\nDisallow: /from-www")
	}))
	defer site.Close()
	siteAddr := strings.TrimPrefix(site.URL, "http://")
	_, port, err := net.SplitHostPort(siteAddr)
	require.NoError(t, err)

	// example.com and www.example.com both resolve to the test server
	opts := retryablehttp.DefaultOptionsSingle
	opts.WrapTransport = func(rt http.RoundTripper) http.RoundTripper {
		if tr, ok := rt.(*http.Transport); ok {
			tr.Proxy = nil
			tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, siteAddr)
			}
		}
		return rt
	}
	client := retryablehttp.NewClient(opts)

	scopeManager, err := scope.NewManager(nil, nil, "dn", false)
	require.NoError(t, err)
	kf := New(client, "robotstxt", func(u *url.URL, root string) bool {
		ok, err := scopeManager.Validate(u, root)
		return err == nil && ok
	})
	reqs, err := kf.Request("http://example.com:" + port)
	require.NoError(t, err)

	var urls []string
	for _, r := range reqs {
		urls = append(urls, r.URL)
	}
	require.Equal(t, []string{"http://www.example.com:" + port + "/from-www"}, urls, "an in-scope redirect must keep the directives of the redirected robots.txt")
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"example.com:" + port, "www.example.com:" + port}, hosts, "the redirect must be followed to www.example.com")
}

func TestSitemapXmlRedirectStaysInScope(t *testing.T) {
	var evilHits atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		_, _ = fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>%s/secret-from-evil</loc></url></urlset>`, evilURL(r))
	}))
	defer evil.Close()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+"/sitemap.xml", http.StatusFound)
	}))
	defer site.Close()
	siteHost := parseURLHost(t, site.URL)

	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	kf := New(client, "sitemapxml", func(u *url.URL, root string) bool { return u.Host == siteHost })
	reqs, err := kf.Request(site.URL)
	require.NoError(t, err)
	for _, r := range reqs {
		require.False(t, strings.Contains(r.URL, "secret-from-evil"), "an out-of-scope redirect must not leak another origin's sitemap URLs")
	}
	require.Zero(t, evilHits.Load(), "an out-of-scope redirect target must not receive any request")
}

func evilURL(r *http.Request) string {
	return "http://" + r.Host
}

func parseURLHost(t *testing.T, raw string) string {
	u, err := url.Parse(raw)
	require.NoError(t, err)
	return u.Host
}
