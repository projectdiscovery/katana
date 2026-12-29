package crawler

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// Two component instances of the same shape put two controls with the same
// XPath into two different shadow roots. An XPath is unique in the document
// only, so the key that dedupes candidates has to carry the shadow path, or
// the second control is dropped as a repeat of the first.
func TestInteractiveKeyTellsShadowRootsApart(t *testing.T) {
	first := &types.HTMLElement{XPath: "/html/body/div/button", ShadowRoot: true, ShadowPath: "/html/body/div[1]|0"}
	second := &types.HTMLElement{XPath: "/html/body/div/button", ShadowRoot: true, ShadowPath: "/html/body/div[2]|0"}
	document := &types.HTMLElement{XPath: "/html/body/div/button"}

	require.NotEqual(t, interactiveKey(first), interactiveKey(second), "two shadow roots must not share a key")
	require.NotEqual(t, interactiveKey(first), interactiveKey(document), "a shadow control is not the document control of the same XPath")
	require.Equal(t, interactiveKey(document), interactiveKey(&types.HTMLElement{XPath: "/html/body/div/button"}),
		"a document control keeps its XPath as the key")
	require.Empty(t, interactiveKey(nil))
	require.Empty(t, interactiveKey(&types.HTMLElement{}), "an element with neither route is not a candidate")
}

// A form is matched to the live page by its hash, and the crawl dedupes the
// forms of a page by it. Two component instances hold forms of the same shape,
// so without the shadow path the second form is taken for the first: it is
// never queued, and a replay fills the wrong instance.
func TestFormHashTellsShadowFormsApart(t *testing.T) {
	field := &types.HTMLElement{TagName: "INPUT", XPath: "/input", Attributes: map[string]string{"name": "city"}}
	first := &types.HTMLForm{
		TagName: "FORM", Action: "http://127.0.0.1/submit", Method: "post",
		ShadowRoot: true, ShadowPath: "/html/body/div[1]|0",
		Elements: []*types.HTMLElement{field},
	}
	second := &types.HTMLForm{
		TagName: "FORM", Action: "http://127.0.0.1/submit", Method: "post",
		ShadowRoot: true, ShadowPath: "/html/body/div[2]|0",
		Elements: []*types.HTMLElement{field},
	}

	require.NotEqual(t, first.Hash(), second.Hash(), "two shadow forms of the same shape must not share a hash")

	same := *first
	require.Equal(t, first.Hash(), same.Hash(), "the hash of one form is stable")
}
