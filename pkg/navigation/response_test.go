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
