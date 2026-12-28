//go:build !(386 || windows)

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

// TestJsluicePlaceholderNeverReachesTheCrawl covers the endpoint jsluice
// reports for a URL built from an expression the parser cannot resolve: the
// crawl has to ask for the part of the URL the page names, never for the
// marker that stands in for the expression.
func TestJsluicePlaceholderNeverReachesTheCrawl(t *testing.T) {
	base, err := urlutil.Parse("https://example.com/app/")
	require.NoError(t, err)

	html := `<html><body><script>
		fetch("/api/items/" + id);
		fetch("/login?redirect=" + url + "&method=oauth");
		fetch("/api/plain/list.json");
	</script></body></html>`

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	resp := &navigation.Response{
		Resp:   &http.Response{Request: (&http.Request{URL: base.URL}).WithContext(context.Background())},
		Reader: doc,
	}
	p := NewResponseParser()
	p.InitWithOptions(&Options{ScrapeJSLuiceResponses: true})

	var queued []string
	for _, req := range p.ParseResponse(resp) {
		queued = append(queued, req.URL)
	}
	require.NotEmpty(t, queued)
	require.Contains(t, queued, "https://example.com/api/items/")
	require.Contains(t, queued, "https://example.com/login?method=oauth")
	require.Contains(t, queued, "https://example.com/api/plain/list.json")
	for _, target := range queued {
		require.NotContains(t, target, "EXPR", "a URL carrying jsluice's expression placeholder is not a page: %s", target)
	}
}
