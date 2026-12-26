package parser

import (
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// parsePageURLs parses pageHTML as the body of a page and returns the urls the
// parser found in it.
func parsePageURLs(t *testing.T, pageHTML string) []string {
	t.Helper()
	parsed, err := urlutil.Parse("https://security-crawl-maze.app/")
	require.NoError(t, err)
	reader, err := goquery.NewDocumentFromReader(strings.NewReader(pageHTML))
	require.NoError(t, err)

	header := http.Header{"Content-Type": []string{"text/html; charset=utf-8"}}
	resp := &navigation.Response{
		Resp:       &http.Response{Request: &http.Request{URL: parsed.URL, Header: header}, Header: header},
		Reader:     reader,
		Body:       pageHTML,
		StatusCode: 200,
	}

	var urls []string
	for _, request := range NewResponseParser().ParseResponse(resp) {
		urls = append(urls, request.URL)
	}
	return urls
}

// The srcdoc attribute holds a whole document, so its links are links of the
// page: an image whose path ends in a dot was cut at the dot, and a short path
// such as /admin was not found at all.
func TestParseSrcDocDocument(t *testing.T) {
	t.Run("image with a dot in the last segment", func(t *testing.T) {
		urls := parsePageURLs(t, `<iframe srcdoc="<img src=/test/html/body/iframe/srcdoc.found>"></iframe>`)
		require.Contains(t, urls, "https://security-crawl-maze.app/test/html/body/iframe/srcdoc.found")
	})

	t.Run("short absolute path", func(t *testing.T) {
		urls := parsePageURLs(t, `<iframe srcdoc="<a href='/admin'>admin</a>"></iframe>`)
		require.Contains(t, urls, "https://security-crawl-maze.app/admin")
	})

	t.Run("relative reference", func(t *testing.T) {
		urls := parsePageURLs(t, `<iframe srcdoc="<img src='logo.png'>"></iframe>`)
		require.Contains(t, urls, "https://security-crawl-maze.app/logo.png")
	})

	t.Run("nested srcdoc", func(t *testing.T) {
		urls := parsePageURLs(t, `<iframe srcdoc="<iframe srcdoc=&quot;<a href='/inner'>x</a>&quot;></iframe>"></iframe>`)
		require.Contains(t, urls, "https://security-crawl-maze.app/inner")
	})

	t.Run("empty srcdoc", func(t *testing.T) {
		require.Empty(t, parsePageURLs(t, `<iframe srcdoc="   "></iframe>`))
	})

	t.Run("srcdoc resolving against the page's base", func(t *testing.T) {
		urls := parsePageURLs(t, `<base href="/docs/"><iframe srcdoc="<a href='guide'>x</a>"></iframe>`)
		require.Contains(t, urls, "https://security-crawl-maze.app/docs/guide")
	})
}

// An srcdoc that carries an iframe with an srcdoc of its own, on and on, is
// read only as deep as the limit: a page cannot make the parser recurse for
// ever.
func TestParseSrcDocNestingLimit(t *testing.T) {
	nest := func(page string, levels int) string {
		for i := 0; i < levels; i++ {
			page = fmt.Sprintf(`<iframe srcdoc="%s"></iframe>`, html.EscapeString(page))
		}
		return page
	}

	// within the limit the innermost document is read
	require.Contains(t, parsePageURLs(t, nest(`<a href="/outer">x</a>`, 3)),
		"https://security-crawl-maze.app/outer")

	// past it the parser stops rather than following the nesting down
	require.NotContains(t, parsePageURLs(t, nest(`<a href="/outer">x</a>`, maxSrcDocNesting+5)),
		"https://security-crawl-maze.app/outer")

	// the bound is exact: the document at the limit is read, the next is not
	require.Contains(t, parsePageURLs(t, nest(`<a href="/edge">x</a>`, maxSrcDocNesting)),
		"https://security-crawl-maze.app/edge")
	require.NotContains(t, parsePageURLs(t, nest(`<a href="/edge">x</a>`, maxSrcDocNesting+1)),
		"https://security-crawl-maze.app/edge")
}

// An inline document's own <base> resolves against the base of the page that
// carries it, rather than replacing it.
func TestParseSrcDocOwnBase(t *testing.T) {
	urls := parsePageURLs(t, `<base href="/docs/"><iframe srcdoc="<base href='../v2/'><a href='guide'>x</a>"></iframe>`)
	require.Contains(t, urls, "https://security-crawl-maze.app/v2/guide")

	// a base that is not an http(s) url leaves the page's base in place
	urls = parsePageURLs(t, `<base href="/docs/"><iframe srcdoc="<base href='javascript:void(0)'><a href='guide'>x</a>"></iframe>`)
	require.Contains(t, urls, "https://security-crawl-maze.app/docs/guide")
}

// The headers belong to the response, not to the documents an iframe carries,
// so a header is not read again for every srcdoc on the page.
func TestParseSrcDocDoesNotRepeatHeaders(t *testing.T) {
	parsed, err := urlutil.Parse("https://security-crawl-maze.app/")
	require.NoError(t, err)

	header := http.Header{
		"Content-Type": []string{"text/html; charset=utf-8"},
		"Refresh":      []string{"0; url=/next"},
	}
	page := `<iframe srcdoc="<a href=/a>x</a>"></iframe><iframe srcdoc="<a href=/b>x</a>"></iframe>`
	reader, err := goquery.NewDocumentFromReader(strings.NewReader(page))
	require.NoError(t, err)
	resp := &navigation.Response{
		Resp:   &http.Response{Request: &http.Request{URL: parsed.URL, Header: header}, Header: header},
		Reader: reader,
		Body:   page,
	}

	var refreshes int
	for _, request := range NewResponseParser().ParseResponse(resp) {
		if request.URL == "https://security-crawl-maze.app/next" {
			refreshes++
		}
	}
	require.Equal(t, 1, refreshes, "the Refresh header is read once, not once per srcdoc")
}

// Custom fields describe the page, so a page carrying srcdoc iframes returns
// one carrier for them, not one more per inline document.
func TestParseSrcDocDoesNotRepeatCustomFields(t *testing.T) {
	parsed, err := urlutil.Parse("https://security-crawl-maze.app/")
	require.NoError(t, err)

	for _, part := range []string{"header", "body", "response"} {
		t.Run(part, func(t *testing.T) {
			output.CustomFieldsMap = map[string]output.CustomFieldConfig{
				"field": {Name: "field", Type: "regex", Part: part, CompileRegex: []*regexp.Regexp{regexp.MustCompile(`Server: ECS|token-[0-9]+`)}},
			}
			t.Cleanup(func() { output.CustomFieldsMap = make(map[string]output.CustomFieldConfig) })

			header := http.Header{"Server": []string{"ECS (x)"}}
			page := `<iframe srcdoc="<a href=/a>token-1</a>"></iframe><iframe srcdoc="<a href=/b>token-1</a>"></iframe>`
			reader, err := goquery.NewDocumentFromReader(strings.NewReader(page))
			require.NoError(t, err)
			resp := &navigation.Response{
				Resp:   &http.Response{Request: &http.Request{URL: parsed.URL, Header: header}, Header: header},
				Reader: reader,
				Body:   page,
			}

			var carriers int
			var urls []string
			for _, request := range NewResponseParser().ParseResponse(resp) {
				if len(request.CustomFields) > 0 {
					carriers++
				}
				urls = append(urls, request.URL)
			}
			require.Equal(t, 1, carriers, "the page's custom fields are matched once, not once per srcdoc")
			require.Contains(t, urls, "https://security-crawl-maze.app/b")
		})
	}
}
