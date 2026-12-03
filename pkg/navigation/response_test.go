package navigation

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"
)

func newTestResponse(t *testing.T, pageURL, body string) *Response {
	t.Helper()
	parsed, err := url.Parse(pageURL)
	require.NoError(t, err)
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(t, err)
	return &Response{
		Resp:   &http.Response{Request: &http.Request{URL: parsed}},
		Reader: doc,
	}
}

func TestAbsoluteURLRespectsBaseHref(t *testing.T) {
	resp := newTestResponse(t, "https://example.com/dir/page.html", `<html><head><base href="https://cdn.example.com/assets/"></head><body></body></html>`)
	require.Equal(t, "https://cdn.example.com/assets/app.js", resp.AbsoluteURL("app.js"))
	require.Equal(t, "https://cdn.example.com/lib/x.css", resp.AbsoluteURL("/lib/x.css"))
}

func TestAbsoluteURLWithoutBaseHref(t *testing.T) {
	resp := newTestResponse(t, "https://example.com/dir/page.html", `<html><body></body></html>`)
	require.Equal(t, "https://example.com/dir/app.js", resp.AbsoluteURL("app.js"))
}

func TestAbsoluteURLIgnoresRelativeBaseHref(t *testing.T) {
	resp := newTestResponse(t, "https://example.com/dir/page.html", `<html><head><base href="/assets/"></head></html>`)
	require.Equal(t, "https://example.com/dir/app.js", resp.AbsoluteURL("app.js"))
}

func TestAbsoluteURLStripsWhitespaceLikeABrowser(t *testing.T) {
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
		require.Equal(t, want, resp.AbsoluteURL(in), "input %q", in)
	}
}

func TestAbsoluteURLIgnoresNonHTTPBaseHref(t *testing.T) {
	for _, base := range []string{"javascript:void(0)", "data:text/html,x", "mailto:a@b.c", "https:///path/", "https://:443/"} {
		resp := newTestResponse(t, "https://example.com/dir/page.html", `<html><head><base href="`+base+`"></head></html>`)
		require.Equal(t, "https://example.com/dir/app.js", resp.AbsoluteURL("app.js"), base)
	}
}

func TestAbsoluteURLTrimsBaseHref(t *testing.T) {
	resp := newTestResponse(t, "https://example.com/dir/page.html", "<html><head><base href=\"\n https://cdn.example.com/a\tssets/ \"></head></html>")
	require.Equal(t, "https://cdn.example.com/assets/app.js", resp.AbsoluteURL("app.js"))
}
