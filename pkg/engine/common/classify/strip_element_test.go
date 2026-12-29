package classify

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestClassifyLongArticleWithAChallengeHeadingIsAPage pins that a heading
// phrase alone does not make a long 200 page an interstitial: an article
// titled "Security check" that mentions a challenge marker is still an article,
// and its links are parsed.
func TestClassifyLongArticleWithAChallengeHeadingIsAPage(t *testing.T) {
	c := New(Options{})
	body := `<html><head><title>Security check</title></head><body><h1>Security check</h1><p>` +
		strings.Repeat("how a site decides whether a visitor is a person. ", 120) +
		`</p><p>It reads the cf-mitigated header and looks for window._cf_chl_opt before it serves the challenge.</p></body></html>`

	verdict := c.Classify(Input{
		URL:        "https://example.com/blog/security-check",
		StatusCode: http.StatusOK,
		Body:       body,
	})
	require.Equal(t, KindPage, verdict.Kind)
	require.False(t, verdict.SkipParse())
}

// TestStripElementMatchesTheWholeElementName pins that removing <head> leaves a
// <header> alone: the visible content of a header is part of the page.
func TestStripElementMatchesTheWholeElementName(t *testing.T) {
	body := `<html><header><h1>Shop</h1><a href="/cart">cart</a></header><head><title>Page not found</title></head><body>gone</body></html>`
	stripped := stripElement(body, "head")

	require.Contains(t, stripped, "Shop")
	require.Contains(t, stripped, `href="/cart"`)
	require.NotContains(t, stripped, "Page not found")
}

// TestIndexElementSkipsALongerName pins the helper the strip relies on.
func TestIndexElementSkipsALongerName(t *testing.T) {
	text := "<header>x</header><head>y</head>"
	at := indexElement(text, "<head", 0)
	require.Equal(t, strings.Index(text, "<head>"), at)
	require.Equal(t, -1, indexElement("<header>only</header>", "<head", 0))
}
