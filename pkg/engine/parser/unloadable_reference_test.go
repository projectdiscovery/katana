package parser

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// parseDocument runs the parser over one document and returns the URLs it
// would request.
func parseDocument(t *testing.T, html string) []string {
	t.Helper()
	base, err := urlutil.Parse("https://example.com/dir/page.html")
	require.NoError(t, err)
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	resp := &navigation.Response{
		Resp:   &http.Response{Request: (&http.Request{URL: base.URL}).WithContext(context.Background())},
		Reader: doc,
	}
	p := NewResponseParser()
	p.InitWithOptions(&Options{AutomaticFormFill: true})
	var urls []string
	for _, req := range p.ParseResponse(resp) {
		urls = append(urls, req.URL)
	}
	return urls
}

// TestReferencesABrowserNeverLoadsAreNotRequested covers the references a page
// carries that name no document a browser loads. Resolving them against the
// document turned "javascript:alert(1)" into a path on the target, so the
// crawl asked for a page no browser ever asks for.
func TestReferencesABrowserNeverLoadsAreNotRequested(t *testing.T) {
	t.Run("anchor schemes", func(t *testing.T) {
		for _, href := range []string{
			"javascript:void(0)",
			"data:text/html,<b>x</b>",
			"mailto:someone@example.com",
			"tel:+15551234567",
			"blob:https://example.com/8f4a",
			"about:blank",
			"file:///etc/passwd",
			"view-source:https://example.com/",
		} {
			urls := parseDocument(t, `<a href="`+href+`">x</a>`)
			require.Empty(t, urls, "%s must not be requested, got %v", href, urls)
		}
	})

	t.Run("a path that holds a colon is still a path", func(t *testing.T) {
		urls := parseDocument(t, `<a href="/blog/10:30-notes">x</a>`)
		require.Equal(t, []string{"https://example.com/blog/10:30-notes"}, urls)
	})

	t.Run("form actions", func(t *testing.T) {
		for _, action := range []string{"javascript:alert(1)", "data:text/html,x", "mailto:x@example.com", "tel:+15551234567"} {
			html := `<form action="` + action + `"><input name="a" value="b"></form>`
			require.Empty(t, parseDocument(t, html), "%s must not be submitted", action)
		}
	})

	t.Run("formaction buttons", func(t *testing.T) {
		html := `<form action="/ok"><button formaction="javascript:x">go</button></form>`
		urls := parseDocument(t, html)
		require.Equal(t, []string{"https://example.com/ok"}, urls, "only the form's own action is requested")
	})

	t.Run("a websocket endpoint is still reported", func(t *testing.T) {
		base, err := urlutil.Parse("https://example.com/dir/page.html")
		require.NoError(t, err)
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(`<html><body><script>new WebSocket("wss://example.com/socket");</script></body></html>`))
		require.NoError(t, err)
		resp := &navigation.Response{
			Resp:   &http.Response{Request: (&http.Request{URL: base.URL}).WithContext(context.Background())},
			Reader: doc,
			Body:   `<script>new WebSocket("wss://example.com/socket");</script>`,
		}
		p := NewResponseParser()
		var urls []string
		for _, req := range p.ParseResponse(resp) {
			urls = append(urls, req.URL)
		}
		require.Contains(t, urls, "wss://example.com/socket")
	})
}

// TestObjectParametersThatAreNotReferences covers the parameter values an
// embed carries as settings: only a value that reads as a reference is
// requested, so allowfullscreen=true does not become a path on the target.
func TestObjectParametersThatAreNotReferences(t *testing.T) {
	html := `<object data="/movie.swf">
		<param name="allowfullscreen" value="true">
		<param name="wmode" value="opaque">
		<param name="quality" value="1000">
		<param name="movie" value="/movie.swf">
		<param name="src" value="player.swf">
	</object>`
	urls := parseDocument(t, html)
	require.Equal(t, []string{
		"https://example.com/movie.swf",
		"https://example.com/movie.swf",
		"https://example.com/dir/player.swf",
	}, urls)
}

// TestObjectParameterWithBackslashIsAReference covers a reference written with
// the separator a Windows path uses: it names a file all the same.
func TestObjectParameterWithBackslashIsAReference(t *testing.T) {
	html := `<object><param name="movie" value="assets\movie.swf"></object>`
	urls := parseDocument(t, html)
	require.Equal(t, []string{"https://example.com/dir/assets/movie.swf"}, urls)
}

// TestObjectParameterWithDotlessBackslashIsAReference is the case that depends
// on the backslash: with no dot in the value, nothing else makes it look like a
// reference, so taking the backslash handling out changes the outcome.
func TestObjectParameterWithDotlessBackslashIsAReference(t *testing.T) {
	html := `<object><param name="movie" value="assets\movie"></object>`
	urls := parseDocument(t, html)
	require.Equal(t, []string{"https://example.com/dir/assets/movie"}, urls)
}
