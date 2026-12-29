package parser

import (
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// parseStyleSheetURLs runs every parser on a stylesheet response the way the
// crawl does, and returns the URLs the response contributes.
func parseStyleSheetURLs(t *testing.T, sheetURL, contentType, body string) []string {
	t.Helper()
	parsed, err := urlutil.Parse(sheetURL)
	require.NoError(t, err)
	header := http.Header{}
	if contentType != "" {
		header.Set("Content-Type", contentType)
	}
	resp := &navigation.Response{
		Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: header},
		Body: body,
	}
	var urls []string
	for _, request := range NewResponseParser().ParseResponse(resp) {
		urls = append(urls, request.URL)
	}
	sort.Strings(urls)
	return urls
}

// A stylesheet a page links declares references of its own: a browser requests
// them when it applies the sheet, so the crawl does too.
func TestStyleSheetReferencesAreCrawled(t *testing.T) {
	body := `.a{background:url(/img/bg.png)}
@import "/css/theme.css";
.b{background-image:image-set("/img/one.png" 1x, "/img/two.png" 2x)}
.c{filter:url(#blur)} .d{background:url(data:image/png;base64,AAAA)}`
	got := parseStyleSheetURLs(t, "https://example.com/css/site.css", "text/css; charset=utf-8", body)
	require.Equal(t, []string{
		"https://example.com/css/theme.css",
		"https://example.com/img/bg.png",
		"https://example.com/img/one.png",
		"https://example.com/img/two.png",
	}, got, "the references of the sheet resolve against the sheet, and a fragment or data uri is not requested")
}

// The path is enough to know a response is a stylesheet, whatever the server
// says its content type is, and a query string does not hide it.
func TestStyleSheetIsRecognisedByItsPath(t *testing.T) {
	got := parseStyleSheetURLs(t, "https://example.com/theme.css?v=3", "", ".a{background:url(/img/a.png)}")
	require.Equal(t, []string{"https://example.com/img/a.png"}, got)
}

// A page that declares the same reference inline is unchanged: the stylesheet
// parser reads stylesheet responses only.
func TestStyleSheetParserLeavesAPageAlone(t *testing.T) {
	got := parseStyleSheetURLs(t, "https://example.com/page", "text/html", `<html><body>url(/not/a/reference)</body></html>`)
	require.Empty(t, got, "text that is not a stylesheet contributes nothing")
}

// A reference that is not a URL to request is dropped the way the inline
// parser drops it.
func TestStyleSheetDropsReferencesThatAreNotRequests(t *testing.T) {
	body := `.a{background:url(#only-a-fragment)} .b{background:url(javascript:alert(1))} .c{background:url(mailto:a@b.c)}`
	got := parseStyleSheetURLs(t, "https://example.com/s.css", "text/css", body)
	require.Empty(t, got)
	require.False(t, strings.Contains(strings.Join(got, ","), "javascript"), "a javascript reference is never a request")
}
