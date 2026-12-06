package hybrid

import (
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/stretchr/testify/require"
)

// An attribute value is written into the pseudo-HTML verbatim by the DOM
// reconstruction, so it must be escaped: a quote or tag inside a value must
// not break out of the attribute and inject elements into the document the
// link parsers then read.
func TestBuildDOMEscapesAttributeValues(t *testing.T) {
	root := &proto.DOMNode{
		NodeType:  1,
		LocalName: "a",
		Attributes: []string{
			"title", `x"><script src="/injected.found"></script><i x="`,
			"href", "/real.found?a=1&b=<2>",
		},
	}
	var b strings.Builder
	traverseDOMNode(root, &b, true)

	doc, err := goquery.NewDocumentFromReader(strings.NewReader(b.String()))
	require.NoError(t, err)
	require.Zero(t, doc.Find("script").Length(), "an attribute value must not inject elements")
	require.Zero(t, doc.Find("i").Length(), "an attribute value must not inject elements")

	href, ok := doc.Find("a").Attr("href")
	require.True(t, ok)
	require.Equal(t, "/real.found?a=1&b=<2>", href, "the href value must round-trip through the escaping")

	title, ok := doc.Find("a").Attr("title")
	require.True(t, ok)
	require.Equal(t, `x"><script src="/injected.found"></script><i x="`, title)
}

// The body fed to the regex endpoint parser must keep decoded attribute
// values: escaping turns & into &amp;, and the endpoint regex stops at the
// semicolon, corrupting every endpoint with an entity in its query.
func TestTraverseDOMRawBodyKeepsDecodedValues(t *testing.T) {
	root := &proto.DOMNode{
		NodeType:  1,
		LocalName: "a",
		Attributes: []string{
			"href", "./page?a=1&b=2",
			"title", `x"><script src="/injected.found"></script>`,
		},
	}
	var raw strings.Builder
	traverseDOMNode(root, &raw, false)

	endpoints := utils.ExtractBodyEndpoints(raw.String())
	require.Contains(t, endpoints, "./page?a=1&b=2", "the regex endpoint parser must see the decoded query")
}
