package classify

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// DataDome and Imperva send their header on every response, not only on the
// interstitial: trusting it on a 200 made every page of those sites a challenge
// and the crawl stopped at the seed.
func TestProtectionHeaderAloneDoesNotMakeA200AChallenge(t *testing.T) {
	classifier := New(Options{})

	verdict := classifier.Classify(Input{
		URL:        "https://shop.example/catalogue",
		StatusCode: http.StatusOK,
		Header:     http.Header{"X-Datadome": []string{"protected"}},
		Body:       `<html><head><title>Catalogue</title></head><body><h1>Catalogue</h1></body></html>`,
	})
	require.Equal(t, KindPage, verdict.Kind, "a header the site sends everywhere is not a challenge")

	rejected := classifier.Classify(Input{
		URL:        "https://shop.example/catalogue",
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"X-Datadome": []string{"protected"}},
		Body:       `<html><head><title>Blocked</title></head><body></body></html>`,
	})
	require.Equal(t, KindChallenge, rejected.Kind, "a rejected status makes the same header evidence")
}

// A page about bot protection carries the same words as the interstitial.
func TestChallengeMarkerAloneDoesNotMakeA200AChallenge(t *testing.T) {
	classifier := New(Options{})

	verdict := classifier.Classify(Input{
		URL:        "https://news.example/ddos-guard-review",
		StatusCode: http.StatusOK,
		Body: `<html><head><title>DDoS-Guard reviewed</title></head><body><h1>DDoS-Guard reviewed</h1>` +
			strings.Repeat("<p>the service answers with ddos-guard markers</p>", 20) + `</body></html>`,
	})
	require.Equal(t, KindPage, verdict.Kind, "an article that mentions the marker is not an interstitial")

	interstitial := classifier.Classify(Input{
		URL:        "https://news.example/",
		StatusCode: http.StatusOK,
		Body:       `<html><head><title>Just a moment...</title></head><body>ddos-guard</body></html>`,
	})
	require.Equal(t, KindChallenge, interstitial.Kind, "a marker with an interstitial title is evidence")
}

// A reference page about 404s is not a missing page, and a short page that says
// it is missing is.
func TestNotFoundPhraseNeedsASecondSignal(t *testing.T) {
	classifier := New(Options{})

	reference := classifier.Classify(Input{
		URL:        "https://docs.example/404",
		StatusCode: http.StatusOK,
		Body: `<html><head><title>404 Not Found - HTTP | MDN</title></head><body><h1>404 Not Found</h1>` +
			strings.Repeat("<p>the server cannot find the requested resource</p>", 120) + `</body></html>`,
	})
	require.Equal(t, KindPage, reference.Kind, "a long page whose heading names 404 is a page")

	missing := classifier.Classify(Input{
		URL:        "https://docs.example/gone",
		StatusCode: http.StatusOK,
		Body:       `<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>Sorry.</p></body></html>`,
	})
	require.Equal(t, KindSoftNotFound, missing.Kind, "a short page that says it is missing is one")
}

// The head, script and navigation a site puts on every page must not decide the
// fingerprint: taken over the markup, the boilerplate a real page shares with
// the error template filled the window and every page matched.
func TestFingerprintIgnoresTheHeadAndScript(t *testing.T) {
	page := `<html><body><h1>Blue mug</h1><p>a mug in blue</p></body></html>`
	withHead := `<html><head><title>Shop</title><script>` +
		strings.Repeat(`function update(i){cart[i]=i;render(cart);} `, 40) +
		`</script></head><body><h1>Blue mug</h1><p>a mug in blue</p></body></html>`

	pageFingerprint, _ := fingerprint("https://shop.example/product", page)
	headFingerprint, _ := fingerprint("https://shop.example/product", withHead)
	require.Equal(t, pageFingerprint, headFingerprint,
		"a head and a script must not change the fingerprint of the page")
}
