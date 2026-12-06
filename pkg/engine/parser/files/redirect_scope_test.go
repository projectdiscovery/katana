package files

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A cross-origin redirect on the seed /robots.txt must not feed another
// origin's directives into the results. In-scope redirects (here the same
// host) keep working.
func TestRobotsTxtRedirectStaysInScope(t *testing.T) {
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
}

func TestSitemapXmlRedirectStaysInScope(t *testing.T) {
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	reqs, _ := kf.Request(site.URL)
	for _, r := range reqs {
		require.False(t, strings.Contains(r.URL, "secret-from-evil"), "an out-of-scope redirect must not leak another origin's sitemap URLs")
	}
}

func evilURL(r *http.Request) string {
	return "http://" + r.Host
}

func parseURLHost(t *testing.T, raw string) string {
	u, err := url.Parse(raw)
	require.NoError(t, err)
	return u.Host
}
