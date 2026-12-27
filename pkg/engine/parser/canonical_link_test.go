package parser

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/stretchr/testify/require"
)

// parsePageForLinks parses body as the document at pageURL and returns the
// requests the parser found in it.
func parsePageForLinks(t *testing.T, pageURL, body string) []*navigation.Request {
	t.Helper()
	parsed, err := url.Parse(pageURL)
	require.NoError(t, err)
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(t, err)
	doc.Url = parsed
	return NewResponseParser().ParseResponse(&navigation.Response{
		Resp:         &http.Response{Request: &http.Request{URL: parsed}, Header: http.Header{"Content-Type": []string{"text/html"}}},
		Reader:       doc,
		Body:         body,
		RootHostname: parsed.Host,
	})
}

// TestLinkReferenceIsReadAsABrowserReadsIt checks that a reference is turned
// into the URL a browser would request, so a page reached through another
// spelling of the same URL is not a second URL to the crawler.
func TestLinkReferenceIsReadAsABrowserReadsIt(t *testing.T) {
	tests := []struct {
		name string
		href string
		want string
	}{
		{"as written", "/dup/page", "https://example.com/dup/page"},
		{"host case", "https://EXAMPLE.COM/dup/page", "https://example.com/dup/page"},
		{"scheme and host case", "HTTPS://Example.Com/dup/page", "https://example.com/dup/page"},
		{"default port", "https://example.com:443/dup/page", "https://example.com/dup/page"},
		{"trailing dot kept", "https://example.com./dup/page", "https://example.com./dup/page"},
		{"backslash", `\dup\page`, "https://example.com/dup/page"},
		{"backslash segment", `/dup\page`, "https://example.com/dup/page"},
		{"encoded dot segment", "/a/%2e%2e/dup/page", "https://example.com/dup/page"},
		{"plain dot segment", "/a/b/../dup/./page", "https://example.com/a/dup/page"},
		{"query kept", "/dup/page?a=%2E%2E", "https://example.com/dup/page?a=%2E%2E"},
		{"other host kept", "https://other.example/dup/page", "https://other.example/dup/page"},
		{"non special scheme kept", "ssh://Host.example/x", "ssh://Host.example/x"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			requests := parsePageForLinks(t, "https://example.com/a/b/page.html", `<a href="`+test.href+`">x</a>`)
			require.Len(t, requests, 1)
			require.Equal(t, test.want, requests[0].URL)
		})
	}
}

// TestOnePageIsOneLink checks the spellings of one URL against each other: a
// page that links the same target four ways must not make the crawler request
// it four times.
func TestOnePageIsOneLink(t *testing.T) {
	body := `<html><body>
<a href="/dup/page">a</a>
<a href="HTTPS://EXAMPLE.COM:443/dup/page">b</a>
<a href="\dup\page">c</a>
<a href="/a/%2e%2e/dup/page">d</a>
</body></html>`
	requests := parsePageForLinks(t, "https://example.com/a/b/page.html", body)
	require.Len(t, requests, 4)
	for _, request := range requests {
		require.Equal(t, "https://example.com/dup/page", request.URL)
	}
}
