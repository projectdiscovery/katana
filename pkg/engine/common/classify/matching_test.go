package classify

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The shop pages below are the same site with the same header, nav and footer,
// which is the worst case for a body comparison: only the middle differs.
func shopPage(title, heading, middle string) string {
	return `<html><head><title>` + title + `</title><meta charset="utf-8">` +
		`<link rel="stylesheet" href="/s.css"></head><body><header class="site-header">` +
		`<a href="/">Example Shop</a><nav><a href="/catalog">Catalog</a><a href="/about">About</a>` +
		`<a href="/contact">Contact</a></nav></header><main><h1>` + heading + `</h1>` +
		middle + `</main><footer><p>Example Shop, 1 Market Street</p></footer></body></html>`
}

func notFoundPage(heading, path string) string {
	return shopPage("Example Shop", heading, `<p>The address `+path+
		` does not match anything in our catalog. Check the spelling or browse the catalog.</p>`+
		`<form action="/search"><input name="q"></form>`)
}

func productPage() string {
	return shopPage("Blue widget - Example Shop", "Blue widget",
		`<p>Solid steel, painted blue, ships in two days. 24 in stock.</p>`+
			`<form action="/cart"><input name="qty"></form>`)
}

func articlePage() string {
	return shopPage("How we pack an order - Example Shop", "How we pack an order",
		`<p>Every order is checked twice and packed in recycled cardboard.</p>`)
}

func listingPage() string {
	return shopPage("Catalog - Example Shop", "Catalog",
		`<ul><li><a href="/p/1">Blue widget</a></li><li><a href="/p/2">Red widget</a></li>`+
			`<li><a href="/p/3">Green widget</a></li></ul>`)
}

// The template threshold is pinned from both sides against these pages. Measured
// hamming distances from the error page of this site: the same template with
// another requested path 0, the same template with another heading 14, and the
// site's own product, article and listing pages 22, 23 and 26. The default of 8
// sits five bits below the nearest page that is not the template, and matches
// the template however the path it echoes changes.
func TestTemplateThresholdIsPinnedFromBothSides(t *testing.T) {
	c := New(Options{})
	errorPage := notFoundPage("We could not find that page", "/gone")
	require.Equal(t, KindError, c.Classify(Input{
		URL: "https://example.com/gone", StatusCode: 404, Body: errorPage,
	}).Kind)

	sameTemplate := c.Classify(Input{
		URL: "https://example.com/also-gone", StatusCode: 200,
		Body: notFoundPage("We could not find that page", "/also-gone"),
	})
	require.Equal(t, KindSoftNotFound, sameTemplate.Kind, "the template with another path is the template")
	require.Contains(t, sameTemplate.Reason, "template")

	for name, body := range map[string]string{
		"product": productPage(),
		"article": articlePage(),
		"listing": listingPage(),
	} {
		verdict := c.Classify(Input{URL: "https://example.com/" + name, StatusCode: 200, Body: body})
		require.Equal(t, KindPage, verdict.Kind, "a real page of the site is not the error template")
	}
}

// The distance the threshold is set from, measured on the pages above so a
// change to the fingerprint or the shingle width shows up as a failing number
// rather than as a silently different classifier.
func TestTemplateDistanceSeparation(t *testing.T) {
	base, _ := fingerprint("https://example.com/gone", notFoundPage("We could not find that page", "/gone"))
	cases := []struct {
		name    string
		url     string
		body    string
		matches bool
	}{
		{"same template other path", "https://example.com/also-gone", notFoundPage("We could not find that page", "/also-gone"), true},
		{"same template other heading", "https://example.com/also-gone", notFoundPage("Sorry, that did not work", "/also-gone"), false},
		{"product page", "https://example.com/p/1", productPage(), false},
		{"article page", "https://example.com/blog/packing", articlePage(), false},
		{"listing page", "https://example.com/catalog", listingPage(), false},
	}
	for _, tc := range cases {
		fp, tokens := fingerprint(tc.url, tc.body)
		require.NotZero(t, tokens, tc.name)
		distance := hammingDistance(base, fp)
		if tc.matches {
			require.LessOrEqual(t, distance, DefaultHammingDistance, "%s: %d bits", tc.name, distance)
			continue
		}
		require.Greater(t, distance, DefaultHammingDistance, "%s: %d bits", tc.name, distance)
	}
}
