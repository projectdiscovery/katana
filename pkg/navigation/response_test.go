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

// a non-special scheme is opaque: the no-slash authority rule is only for
// special schemes, so mailto:user@example.com keeps its text
func TestCollapseAuthoritySlashesKeepsNonSpecialSchemes(t *testing.T) {
	require.Equal(t, "mailto:user@example.com", collapseAuthoritySlashes("mailto:user@example.com"))
	require.Equal(t, "ssh:user@host", collapseAuthoritySlashes("ssh:user@host"))
}

// a browser reads a run of slashes as the authority marker and a repeated
// scheme without "//" as a path on the page
func TestDocumentURLReadsTheSlashesOfAReferenceLikeABrowser(t *testing.T) {
	base, err := url.Parse("https://example.com/dir/page.html")
	require.NoError(t, err)
	resp := Response{Resp: &http.Response{Request: &http.Request{URL: base}}}

	tests := map[string]string{
		"///cdn.example.com/app.js":       "https://cdn.example.com/app.js",
		"////cdn.example.com/a":           "https://cdn.example.com/a",
		"/\\/host/x":                      "https://host/x",
		"\\\\\\host\\x":                   "https://host/x",
		"https:/login":                    "https://example.com/login",
		"https:login":                     "https://example.com/dir/login",
		"https:\\\\login":                 "https://login/",
		"https://other.test/x":            "https://other.test/x",
		"https:///cdn.example.com/app.js": "https://cdn.example.com/app.js",
		"http:/example.com/old":           "http://example.com/old",
		"http:example.com/old":            "http://example.com/old",
		"http:login":                      "http://login/",
		"ftp:example.com/old":             "ftp://example.com/old",
	}
	for in, want := range tests {
		require.Equal(t, want, resp.DocumentURL(in), "input %q", in)
	}
}

// url.Parse leaves the query as written, and a raw space in it breaks the
// request line
func TestResolversEscapeTheQueryLikeABrowser(t *testing.T) {
	base, err := url.Parse("https://example.com/shop/")
	require.NoError(t, err)
	resp := Response{Resp: &http.Response{Request: &http.Request{URL: base}}}

	tests := map[string]string{
		"/find?q=red shoes&p=2":    "https://example.com/find?q=red%20shoes&p=2",
		"?q=red shoes":             "https://example.com/shop/?q=red%20shoes",
		`/find?q="red"&r='<b>'`:    "https://example.com/find?q=%22red%22&r='%3Cb%3E'",
		"/find?q=red%20shoes":      "https://example.com/find?q=red%20shoes",
		"/find?q=red+shoes&x=50%":  "https://example.com/find?q=red+shoes&x=50%",
		"/find?a=1|2&b[]=3&c={d}":  "https://example.com/find?a=1|2&b[]=3&c={d}",
		"mailto:a@b.c?subject=a b": "mailto:a@b.c?subject=a%20b",
	}
	for in, want := range tests {
		require.Equal(t, want, resp.DocumentURL(in), "document reference %q", in)
		require.Equal(t, want, resp.ScriptURL(in), "script reference %q", in)
	}
}
