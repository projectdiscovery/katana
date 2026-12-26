package hybrid

import (
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/katana/pkg/navigation"
)

// A classified service answer leaves the crawl only its ?wsdl probe: the probe
// is built from the URL, and the links an error template carries are not the
// site's. A page no verdict skipped keeps every link it parsed.
func TestKeepPageRequestsLeavesOnlyTheServiceProbe(t *testing.T) {
	requests := []*navigation.Request{
		{URL: "https://shop.example/error?next=/admin", Tag: "a", Attribute: "href"},
		{URL: "https://shop.example/svc/Orders.asmx?wsdl", Tag: "wsdl", Attribute: "service"},
	}

	kept := keepPageRequests(requests, nil, "https://shop.example/svc/Orders.asmx", true)
	require.Len(t, kept, 1, "only the probe survives a WSDL-only plan")
	require.Equal(t, "https://shop.example/svc/Orders.asmx?wsdl", kept[0].URL)

	require.Equal(t, requests, keepPageRequests(requests, nil, "https://shop.example/svc/Orders.asmx", false),
		"a page nothing skipped keeps every link it parsed")
}

// The page plan marks a sign-in wall before the rendered document's forms are
// read, so form extraction must not put the wall's form back.
func TestExtractPageFormsKeepsASignInWallsFormOut(t *testing.T) {
	body := `<html><body><form method="post" action="/session"><input type="password" name="pass"></form></body></html>`
	newResponse := func(skip bool) *navigation.Response {
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
		require.NoError(t, err)
		return &navigation.Response{Reader: doc, SkipForms: skip}
	}

	wall := newResponse(true)
	extractPageForms(wall)
	require.Empty(t, wall.Forms, "a sign-in wall's form is not written out")

	page := newResponse(false)
	extractPageForms(page)
	require.Len(t, page.Forms, 1, "an ordinary page keeps its form")
}

// A page first seen as a sign-in wall can render into an ordinary page, and
// its forms must still reach the result after the rendered body replaces the
// intercepted one.
func TestRenderedPageKeepsItsFormsAfterAnInitialSignInVerdict(t *testing.T) {
	body := `<html><body><form method="post" action="/search"><input type="text" name="q"></form></body></html>`
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(t, err)
	response := &navigation.Response{Reader: doc, SkipForms: true}

	setRenderedBody(response, body)
	extractPageForms(response)
	require.False(t, response.SkipForms, "the rendered document is classified again")
	require.Len(t, response.Forms, 1, "a page rendered after a sign-in verdict keeps its form")
}
