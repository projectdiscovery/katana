package classify

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// Akamai serves ordinary pages with the AkamaiGHost server header, so the
// header is evidence of a challenge only when the status says the request was
// rejected.
func TestClassifyAkamaiServedPage(t *testing.T) {
	c := New(Options{})
	page := c.Classify(Input{
		URL:        "https://example.com/catalog",
		StatusCode: http.StatusOK,
		Header:     header("Server", "AkamaiGHost"),
		Body:       `<html><head><title>Catalog</title></head><body><h1>Catalog</h1></body></html>`,
	})
	require.Equal(t, KindPage, page.Kind)

	rejected := c.Classify(Input{
		URL:        "https://example.com/private",
		StatusCode: http.StatusForbidden,
		Header:     header("Server", "AkamaiGHost"),
		Body:       `<html><body>Access Denied</body></html>`,
	})
	require.Equal(t, KindChallenge, rejected.Kind)
}

// A page that talks about an error is not an error page: only the title and the
// first heading are read for an error template.
func TestClassifyErrorMarkerInBodyOnly(t *testing.T) {
	c := New(Options{})
	article := c.Classify(Input{
		URL:        "https://example.com/blog/500s",
		StatusCode: http.StatusOK,
		Body: `<html><head><title>Fixing a 500</title></head><body><h1>Fixing a 500</h1>` +
			`<p>When the server answers <code>Internal Server Error</code>, read the log first.</p></body></html>`,
	})
	require.Equal(t, KindPage, article.Kind)

	template := c.Classify(Input{
		URL:        "https://example.com/app",
		StatusCode: http.StatusOK,
		Body:       `<html><head><title>Internal Server Error</title></head><body><h1>Oops</h1></body></html>`,
	})
	require.Equal(t, KindError, template.Kind)
}

// A number inside a longer number is not a not-found phrase.
func TestClassifyNotFoundPhraseNeedsItsOwnNumber(t *testing.T) {
	c := New(Options{})
	product := c.Classify(Input{
		URL:        "https://example.com/p/4040",
		StatusCode: http.StatusOK,
		Body:       `<html><head><title>Widget 4040</title></head><body><h1>Widget 4040</h1></body></html>`,
	})
	require.Equal(t, KindPage, product.Kind)

	notFound := c.Classify(Input{
		URL:        "https://example.com/nope",
		StatusCode: http.StatusOK,
		Body:       `<html><head><title>404</title></head><body></body></html>`,
	})
	require.Equal(t, KindSoftNotFound, notFound.Kind)
}

// Every error status is an error document except 401, which is a sign-in wall,
// and 429, which the crawl answers with a backoff instead.
func TestClassifyErrorStatuses(t *testing.T) {
	c := New(Options{})
	for _, status := range []int{
		http.StatusBadRequest,
		http.StatusForbidden,
		http.StatusMethodNotAllowed,
		http.StatusTeapot,
		http.StatusInternalServerError,
		http.StatusBadGateway,
	} {
		verdict := c.Classify(Input{URL: "https://example.com/x", StatusCode: status, Body: `<html><body>no</body></html>`})
		require.Equal(t, KindError, verdict.Kind, "status %d", status)
		require.True(t, verdict.SkipParse(), "status %d", status)
	}
	require.Equal(t, KindLoginWall, c.Classify(Input{URL: "https://example.com/x", StatusCode: http.StatusUnauthorized}).Kind)
	require.Equal(t, KindPage, c.Classify(Input{URL: "https://example.com/x", StatusCode: http.StatusTooManyRequests}).Kind)
}

// The host that keeps answering is the last one evicted, not the first.
func TestClassifierKeepsAFrequentlySeenHost(t *testing.T) {
	c := New(Options{MaxHosts: 2})
	errorPage := shopPage("Example Shop", "We could not find that page",
		`<p>The address does not match anything in our catalog. Check the spelling or browse the catalog.</p>`)
	c.Classify(Input{URL: "https://a.example/missing", StatusCode: http.StatusNotFound, Body: errorPage})
	c.Classify(Input{URL: "https://b.example/missing", StatusCode: http.StatusNotFound, Body: errorPage})
	// a.example is used again, so b.example is the least recently seen
	c.Classify(Input{URL: "https://a.example/also-missing", StatusCode: http.StatusNotFound, Body: errorPage})
	c.Classify(Input{URL: "https://c.example/missing", StatusCode: http.StatusNotFound, Body: errorPage})

	c.mu.Lock()
	_, keptA := c.hosts["a.example"]
	_, keptB := c.hosts["b.example"]
	c.mu.Unlock()
	require.True(t, keptA, "the host seen twice is kept")
	require.False(t, keptB, "the host not seen again is the one evicted")
}

// A short path echoed by an error page is taken out as a token, so two pages of
// the same template still reduce to one fingerprint.
func TestFingerprintShortEchoedPath(t *testing.T) {
	template := `<html><head><title>Example</title></head><body><p>Nothing at %s for you.</p>` +
		`<p>Try the catalog instead of %s, it lists everything we sell.</p></body></html>`
	a := fmt.Sprintf(template, "/a", "/a")
	b := fmt.Sprintf(template, "/b", "/b")

	first, tokens := fingerprint("https://example.com/a", a)
	require.NotZero(t, tokens)
	second, _ := fingerprint("https://example.com/b", b)
	require.Equal(t, first, second)
}

// elementText applies the offsets it finds in the lower-cased copy to that copy:
// a character whose lower-cased form is longer must not shift the heading.
func TestElementTextSurvivesCaseChange(t *testing.T) {
	body := "<p>\u0130stanbul</p><title>Page not found</title>"
	require.Equal(t, "page not found", elementText(body, "title"))
}

// A 404 and a product page share an inline script longer than ScanLimit in
// their head. Templates compare whole documents, so the product page is not
// taken for the 404.
func TestClassifyTemplatesCompareTheWholeBody(t *testing.T) {
	c := New(Options{})
	head := `<html><head><title>Example Shop</title><script>` +
		longScript() + `</script></head><body>`

	missing := c.Classify(Input{
		URL:        "https://shop.example/missing",
		StatusCode: http.StatusNotFound,
		Body:       head + `<h1>Not found</h1></body></html>`,
	})
	require.Equal(t, KindError, missing.Kind)

	page := c.Classify(Input{
		URL:        "https://shop.example/product",
		StatusCode: http.StatusOK,
		Body:       head + `<h1>Blue widget</h1><p>In stock, ships in two days.</p><a href="/cart">Cart</a></body></html>`,
	})
	require.Equal(t, KindPage, page.Kind, page.Reason)
}

// A 200 error page with the same long head teaches its whole document too.
func TestClassifyLearnedErrorPagesCompareTheWholeBody(t *testing.T) {
	c := New(Options{})
	script := longScript()
	head := func(title string) string {
		return `<html><head><title>` + title + `</title><script>` + script + `</script></head><body>`
	}

	failed := c.Classify(Input{
		URL:        "https://shop.example/checkout",
		StatusCode: http.StatusOK,
		Body:       head("Internal Server Error") + `<h1>Something went wrong</h1></body></html>`,
	})
	require.Equal(t, KindError, failed.Kind)

	page := c.Classify(Input{
		URL:        "https://shop.example/product",
		StatusCode: http.StatusOK,
		Body:       head("Example Shop") + `<h1>Blue widget</h1><p>In stock, ships in two days.</p><a href="/cart">Cart</a></body></html>`,
	})
	require.Equal(t, KindPage, page.Kind, page.Reason)
}

// longScript is an inline script longer than ScanLimit whose statements all
// differ, as a bundled one does.
func longScript() string {
	var b strings.Builder
	for i := 0; b.Len() <= DefaultScanLimit; i++ {
		fmt.Fprintf(&b, "cart[%d] = price(%d) ; render(row%d) ;\n", i, i*7, i)
	}
	return b.String()
}
