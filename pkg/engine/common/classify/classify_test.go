package classify

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func header(pairs ...string) http.Header {
	h := make(http.Header, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		h.Set(pairs[i], pairs[i+1])
	}
	return h
}

func TestClassifyRealPage(t *testing.T) {
	c := New(Options{})
	verdict := c.Classify(Input{
		URL:        "https://example.com/products",
		StatusCode: http.StatusOK,
		Header:     header("Content-Type", "text/html"),
		Body: `<html><head><title>Products</title></head><body><h1>Our products</h1>` +
			`<a href="/products/1">one</a></body></html>`,
	})
	require.Equal(t, KindPage, verdict.Kind)
	require.False(t, verdict.SkipParse())
}

// A challenge is recognised by its headers whatever status it carries, and by
// its body when it is served with a 200 status.
func TestClassifyChallenge(t *testing.T) {
	c := New(Options{})
	byHeader := c.Classify(Input{
		URL:        "https://example.com/",
		StatusCode: http.StatusOK,
		Header:     header("Cf-Mitigated", "challenge"),
		Body:       `<html><body>wait</body></html>`,
	})
	require.Equal(t, KindChallenge, byHeader.Kind)
	require.True(t, byHeader.SkipParse())

	byBody := c.Classify(Input{
		URL:        "https://example.com/",
		StatusCode: http.StatusOK,
		Body:       `<html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={}</script></body></html>`,
	})
	require.Equal(t, KindChallenge, byBody.Kind)
	require.Contains(t, byBody.Reason, "Cloudflare")
}

// A 200 page whose own title says it is not there is a soft 404.
func TestClassifySoftNotFoundByPhrase(t *testing.T) {
	c := New(Options{})
	verdict := c.Classify(Input{
		URL:        "https://example.com/gone",
		StatusCode: http.StatusOK,
		Body:       `<html><head><title>Page not found</title></head><body><h1>Page not found</h1></body></html>`,
	})
	require.Equal(t, KindSoftNotFound, verdict.Kind)
	require.True(t, verdict.SkipParse())
}

// shopTemplate is the page a shop serves around a message: header, catalog and
// footer with the heading and the path it was asked for in the middle.
func shopTemplate(heading, path string) string {
	return `<html><head><title>Example Shop</title><meta charset="utf-8">` +
		`<link rel="stylesheet" href="/s.css"></head><body><header class="site-header">` +
		`<a href="/">Example Shop</a><nav><a href="/catalog">Catalog</a><a href="/about">About</a>` +
		`<a href="/contact">Contact</a></nav></header><main><h1>` + heading + `</h1>` +
		`<p>The address ` + path + ` does not match anything in our catalog. Check the spelling or browse the catalog.</p>` +
		`<form action="/search"><input name="q"></form></main>` +
		`<footer><p>Example Shop, 1 Market Street</p></footer></body></html>`
}

// A host that answers an unknown path with 404 and its own error page has
// taught the crawl what that page looks like. The same page served with a 200
// status is a soft 404: it is reported, and its links are not followed.
func TestClassifyLearnedSoftNotFoundTemplate(t *testing.T) {
	c := New(Options{})
	notFound := c.Classify(Input{
		URL:        "https://example.com/gone",
		StatusCode: http.StatusNotFound,
		Body:       shopTemplate("We could not find that page", "/gone"),
	})
	require.Equal(t, KindError, notFound.Kind)
	require.True(t, notFound.SkipParse())

	soft := c.Classify(Input{
		URL:        "https://example.com/also-gone",
		StatusCode: http.StatusOK,
		Body:       shopTemplate("We could not find that page", "/also-gone"),
	})
	require.Equal(t, KindSoftNotFound, soft.Kind)
	require.Contains(t, soft.Reason, "template")
}

// The same body under a different path reduces to one fingerprint, which is
// what lets a template that echoes the path it was asked for be recognised.
func TestFingerprintIgnoresTheRequestedPath(t *testing.T) {
	body := `<html><head><title>Page not found</title></head><body><p>Nothing here: %s</p>` +
		`<a href="/search?q=%s">Search</a></body></html>`
	a := strings.ReplaceAll(strings.ReplaceAll(body, "%s", "/first-page"), "%s", "/first-page")
	b := strings.ReplaceAll(strings.ReplaceAll(body, "%s", "/second-page"), "%s", "/second-page")

	first, tokens := fingerprint("https://example.com/first-page", a)
	require.Greater(t, tokens, 0)
	second, _ := fingerprint("https://example.com/second-page", b)
	require.Equal(t, first, second)
}

// An error template is one host's, not every host's.
func TestClassifyTemplatesArePerHost(t *testing.T) {
	c := New(Options{})
	errorPage := `<html><head><title>Example</title></head><body><div id="shell">` +
		`the page you asked for is unavailable right now</div></body></html>`
	c.Classify(Input{URL: "https://one.example/missing", StatusCode: http.StatusNotFound, Body: errorPage})

	other := c.Classify(Input{URL: "https://two.example/real", StatusCode: http.StatusOK, Body: errorPage})
	require.Equal(t, KindPage, other.Kind)
}

// A framework error page served with a 200 is an error document.
func TestClassifyErrorMarkerOnOK(t *testing.T) {
	c := New(Options{})
	verdict := c.Classify(Input{
		URL:        "https://example.com/api/thing",
		StatusCode: http.StatusOK,
		Body:       `<html><body><h1>Whitelabel Error Page</h1><p>There was an unexpected error.</p></body></html>`,
	})
	require.Equal(t, KindError, verdict.Kind)
	require.True(t, verdict.SkipParse())
}

// A sign-in page is a login wall: its links are the site's, its form is not
// something to submit.
func TestClassifyLoginWall(t *testing.T) {
	c := New(Options{})
	verdict := c.Classify(Input{
		URL:        "https://example.com/account",
		StatusCode: http.StatusOK,
		Body: `<html><head><title>Sign in</title></head><body><form method="post" action="/session">` +
			`<input type="text" name="user"><input type="password" name="pass"><button>Sign in</button>` +
			`</form><a href="/reset">reset</a></body></html>`,
	})
	require.Equal(t, KindLoginWall, verdict.Kind)
	require.False(t, verdict.SkipParse())
	require.True(t, verdict.SkipForms())
}

// A password field on an account page is not a wall.
func TestClassifyPasswordFieldWithoutSignIn(t *testing.T) {
	c := New(Options{})
	verdict := c.Classify(Input{
		URL:        "https://example.com/settings",
		StatusCode: http.StatusOK,
		Body: `<html><head><title>Account settings</title></head><body><h1>Change your password</h1>` +
			`<form method="post" action="/settings/password"><input type="password" name="new"></form>` +
			`</body></html>`,
	})
	require.Equal(t, KindPage, verdict.Kind)
}

// Rails, Laravel and Django put a CSRF token on every page, so a sign-up or a
// change-password form carrying one is still not a wall.
func TestClassifyPasswordFieldWithCSRFTokenWithoutSignIn(t *testing.T) {
	c := New(Options{})
	verdict := c.Classify(Input{
		URL:        "https://example.com/register",
		StatusCode: http.StatusOK,
		Body: `<html><head><title>Create your account</title><meta name="csrf-token" content="abc"></head>` +
			`<body><h1>Create your account</h1><form method="post" action="/users">` +
			`<input type="hidden" name="authenticity_token" value="abc"><input type="email" name="email">` +
			`<input type="password" name="password"><button>Create account</button></form></body></html>`,
	})
	require.Equal(t, KindPage, verdict.Kind)
}

// A host that answers an unknown path with 404 and a template only teaches one
// template per body, and the set of hosts is bounded.
func TestClassifierTemplateSetIsBounded(t *testing.T) {
	c := New(Options{MaxHosts: 2, MaxTemplates: 2})
	for _, host := range []string{"a.example", "b.example", "c.example"} {
		c.Classify(Input{URL: "https://" + host + "/x", StatusCode: http.StatusNotFound, Body: strings.Repeat("error document body ", 20)})
	}
	c.mu.Lock()
	hosts := len(c.hosts)
	c.mu.Unlock()
	require.Equal(t, 2, hosts)
}

// A body that is not a document is not classified: a JSON payload that happens
// to carry a marker word is a payload, not a challenge page.
func TestClassifyIgnoresABodyThatIsNotADocument(t *testing.T) {
	c := New(Options{})

	verdict := c.Classify(Input{
		URL:         "https://example.com/api/items",
		StatusCode:  http.StatusOK,
		ContentType: "application/json",
		Body:        `{"note":"just a moment","ddos-guard":"1"}`,
	})
	require.Equal(t, KindPage, verdict.Kind, "a JSON body must not be read as a challenge")

	html := c.Classify(Input{
		URL:         "https://example.com/",
		StatusCode:  http.StatusOK,
		ContentType: "text/html; charset=utf-8",
		Body:        `<html><head><title>Just a moment</title></head><body><script>window._cf_chl_opt={}</script></body></html>`,
	})
	require.Equal(t, KindChallenge, html.Kind, "an HTML interstitial is still a challenge")
}

// A rejection is an answer about the request, not the host's missing page, so
// its body must not become a template a later 200 is matched against.
func TestClassifyDoesNotLearnATemplateFromARejection(t *testing.T) {
	c := New(Options{})
	body := `<html><head><title>Forbidden</title></head><body>` + strings.Repeat("denied ", 200) + `</body></html>`

	require.Equal(t, KindError, c.Classify(Input{URL: "https://example.com/admin", StatusCode: http.StatusForbidden, Body: body}).Kind)

	verdict := c.Classify(Input{URL: "https://example.com/admin", StatusCode: http.StatusOK, Body: body})
	require.NotContains(t, verdict.Reason, "error template", "a 403 body must not be a learned template")
}
