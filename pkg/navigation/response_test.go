package navigation

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"
)

func TestDocumentURLStripsWhitespaceLikeABrowser(t *testing.T) {
	base, err := url.Parse("https://example.com/dir/page.html")
	require.NoError(t, err)
	resp := Response{Resp: &http.Response{Request: &http.Request{URL: base}}}

	tests := map[string]string{
		"  /spaced.html  ":         "https://example.com/spaced.html",
		"\n\t/templated.html\n":    "https://example.com/templated.html",
		"rel.html ":                "https://example.com/dir/rel.html",
		"/a\n/b.html":              "https://example.com/a/b.html",
		"  #frag":                  "",
		"  https://other.test/x  ": "https://other.test/x",
		"/keep%20inner space.html": "https://example.com/keep%20inner%20space.html",
	}
	for in, want := range tests {
		require.Equal(t, want, resp.DocumentURL(in), "input %q", in)
	}
}

// DocumentURL also serves the header parsers, so it resolves against the
// request URL even when the body declares a <base href>.
func TestDocumentURLResolvesAgainstRequestURL(t *testing.T) {
	parsed, err := url.Parse("https://example.com/dir/page.html")
	require.NoError(t, err)
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(`<html><head><base href="https://cdn.example.com/assets/"></head></html>`))
	require.NoError(t, err)
	resp := Response{Resp: &http.Response{Request: &http.Request{URL: parsed}}, Reader: doc}
	require.Equal(t, "https://example.com/dir/app.js", resp.DocumentURL("app.js"))
}

// an internationalized host names a page a resolver is only asked for in its
// ASCII form, so a reference to one is resolved to that form
func TestDocumentURLWritesAnInternationalizedHostInASCII(t *testing.T) {
	base, err := url.Parse("https://example.com/a/b/page.html")
	require.NoError(t, err)
	resp := Response{Resp: &http.Response{Request: &http.Request{URL: base}}}

	require.Equal(t, "https://xn--fsqu00a.xn--fiqs8s/x", resp.DocumentURL("https://例子.中国/x"))
	require.Equal(t, "https://xn--fsqu00a.xn--fiqs8s/x", resp.DocumentURL("//例子.中国/x"))
	require.Equal(t, "https://xn--i-9bb.example/x", resp.DocumentURL("https://İ.example/x"))
	require.Equal(t, "https://xn--fsqu00a.xn--fiqs8s:8443/x", resp.DocumentURL("https://例子.中国:8443/x"))
	require.Equal(t, "https://example.com/x", resp.DocumentURL("https://example.com/x"))
	// a label a strict lookup refuses does not hold back the labels that can
	// be converted, so the link still names the host a resolver is asked for
	require.Equal(t, "https://my_shop.xn--fsqu00a.xn--fiqs8s/x", resp.DocumentURL("https://my_shop.例子.中国/x"))
}

func TestDocumentURLKeepsLinksWithAStrayPercent(t *testing.T) {
	base, err := url.Parse("https://example.com/dir/page.html")
	require.NoError(t, err)
	resp := Response{Resp: &http.Response{Request: &http.Request{URL: base}}}

	tests := map[string]string{
		"/sale/50%-off":              "https://example.com/sale/50%25-off",
		"100%":                       "https://example.com/dir/100%25",
		"/a%2":                       "https://example.com/a%252",
		"/a%20b%2Fc%zz":              "https://example.com/a%20b%2Fc%25zz",
		"/search?q=100%&p=1":         "https://example.com/search?q=100%&p=1",
		"/page#50%":                  "https://example.com/page",
		"https://other.test/1%.html": "https://other.test/1%25.html",
	}
	for in, want := range tests {
		require.Equal(t, want, resp.DocumentURL(in), "input %q", in)
	}
}
