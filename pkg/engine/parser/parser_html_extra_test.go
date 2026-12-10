package parser

import (
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// parseHTMLURLs runs the full response parser on html and returns the sorted
// URLs found.
func parseHTMLURLs(t *testing.T, html string) []string {
	t.Helper()
	parsed, _ := urlutil.Parse("https://example.com/dir/page")
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	resp := &navigation.Response{
		Resp:   &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{}},
		Reader: doc,
		Body:   html,
	}
	var urls []string
	for _, r := range NewResponseParser().ParseResponse(resp) {
		urls = append(urls, r.URL)
	}
	sort.Strings(urls)
	return urls
}

func TestHTMLExtraResourceParsers(t *testing.T) {
	const base = "https://example.com"
	tests := []struct {
		name string
		html string
		want []string
	}{
		{"meta refresh without an extension", `<meta http-equiv="refresh" content="0; URL='/next'">`, []string{base + "/next"}},
		{"meta refresh unquoted", `<meta http-equiv="Refresh" content="5;url=/login">`, []string{base + "/login"}},
		{"meta refresh to an absolute url", `<meta http-equiv="refresh" content="0;url=https://other.example/x">`, []string{"https://other.example/x"}},
		{"meta refresh without a target", `<meta http-equiv="refresh" content="30">`, nil},
		{"lazy img", `<img src="data:image/gif;base64,AAAA" data-src="/img/a.jpg" data-srcset="/img/a1.jpg 1x, /img/a2.jpg 2x">`, []string{base + "/img/a.jpg", base + "/img/a1.jpg", base + "/img/a2.jpg"}},
		{"lazy source and iframe", `<picture><source data-srcset="/p/a.webp"></picture><iframe data-src="/embed/x"></iframe>`, []string{base + "/embed/x", base + "/p/a.webp"}},
		{"svg use with both href and xlink:href", `<svg><use xlink:href="#local" href="/icons.svg#remote"></use></svg>`, []string{base + "/icons.svg"}},
		{"svg use with only xlink:href", `<svg><use xlink:href="/old.svg#a"></use></svg>`, []string{base + "/old.svg"}},
		{"svg use with two different references", `<svg><use xlink:href="/old.svg#a" href="/new.svg#a"></use></svg>`, []string{base + "/new.svg", base + "/old.svg"}},
		{"lazy flags are not urls", `<img data-lazy="true" data-original="1" data-src="0">`, nil},
		{"lazy value that is a url", `<img data-original="photos/a" data-lazy="img.jpg" data-lazy-src="https://cdn.example.net/x">`, []string{"https://cdn.example.net/x", base + "/dir/img.jpg", base + "/dir/photos/a"}},
		{"lazy data uri ignored", `<img data-src="data:image/png;base64,AAAA">`, nil},
		{"cite attributes", `<q cite="/c/q">a</q><ins cite="/c/ins">b</ins><del cite="/c/del">c</del>`, []string{base + "/c/del", base + "/c/ins", base + "/c/q"}},
		{"svg use and feImage", `<svg><use href="/icons.svg#a"></use><use href="#local"></use><filter><feImage href="/fe.png"></feImage></filter></svg>`, []string{base + "/fe.png", base + "/icons.svg"}},
		{"bgsound", `<bgsound src="/snd/bg.wav">`, []string{base + "/snd/bg.wav"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, parseHTMLURLs(t, tc.html))
		})
	}
}
