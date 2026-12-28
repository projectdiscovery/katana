package classify

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A body that is not a document is still an error when its status says so: a
// JSON 500 carries the Link header a parse would follow, and a JSON 401 is the
// same wall a document 401 is.
func TestClassifyKeepsTheStatusOfANonDocument(t *testing.T) {
	c := New(Options{})
	failed := c.Classify(Input{
		URL:         "https://api.example/items",
		StatusCode:  http.StatusInternalServerError,
		ContentType: "application/json",
		Body:        `{"error":"boom"}`,
	})
	require.Equal(t, KindError, failed.Kind, failed.Reason)

	walled := c.Classify(Input{
		URL:         "https://api.example/items",
		StatusCode:  http.StatusUnauthorized,
		ContentType: "application/json",
		Body:        `{"error":"unauthorized"}`,
	})
	require.Equal(t, KindLoginWall, walled.Kind, walled.Reason)

	ok := c.Classify(Input{
		URL:         "https://api.example/items",
		StatusCode:  http.StatusOK,
		ContentType: "application/json",
		Body:        `{"items":[]}`,
	})
	require.Equal(t, KindPage, ok.Kind, ok.Reason)
}

// A throttled answer is not a template: it answers this request, and a later
// page that looks like it is not the host's missing page.
func TestClassifyDoesNotLearnFromAThrottledAnswer(t *testing.T) {
	c := New(Options{})
	body := `<html><head><title>Page not found</title></head><body><p>` +
		strings.Repeat("word ", 40) + `</p></body></html>`
	verdict := c.Classify(Input{
		URL:        "https://shop.example/missing",
		StatusCode: http.StatusTooManyRequests,
		Body:       body,
	})
	require.Equal(t, KindSoftNotFound, verdict.Kind, "the page's own words still name it")
	require.Empty(t, c.hosts, "a 429 answers this request, so its body is not a template")
}

// An article that quotes an error in its heading is an article: its links are
// the site's, and skipping them loses pages the crawl was meant to reach.
func TestClassifyALongPageAboutAnErrorIsAPage(t *testing.T) {
	c := New(Options{})
	body := `<html><head><title>Internal Server Error: what it means</title></head>` +
		`<body><h1>Internal Server Error</h1><p>` + strings.Repeat("word ", maxErrorWords+50) + `</p></body></html>`
	verdict := c.Classify(Input{
		URL:        "https://blog.example/post",
		StatusCode: http.StatusOK,
		Body:       body,
	})
	require.Equal(t, KindPage, verdict.Kind, verdict.Reason)
}

// The text behind a big inline script is on the page: a body cut at the scan
// limit is not a short one, and the page is not a soft 404 for it.
func TestClassifyCountsTheTextBehindABigScript(t *testing.T) {
	c := New(Options{ScanLimit: 200})
	body := `<html><head><title>Page not found</title><script>` +
		strings.Repeat("var x=1;", 200) + `</script></head><body><p>` +
		strings.Repeat("word ", 400) + `</p></body></html>`
	verdict := c.Classify(Input{
		URL:        "https://shop.example/guide",
		StatusCode: http.StatusOK,
		Body:       body,
	})
	require.Equal(t, KindPage, verdict.Kind, verdict.Reason)
}

// The markup of a heading is not the heading: a link to /p/404 inside an h1
// says nothing about the page the heading is on.
func TestClassifyAHeadingThatLinksToAMissingPage(t *testing.T) {
	c := New(Options{})
	body := `<html><head><title>Reading list</title></head><body>` +
		`<h1>Page <a href="/p/404">archived</a> notes</h1><p>Three notes.</p></body></html>`
	verdict := c.Classify(Input{
		URL:        "https://blog.example/list",
		StatusCode: http.StatusOK,
		Body:       body,
	})
	require.Equal(t, KindPage, verdict.Kind, verdict.Reason)
}

// A sign-in widget in the header of an ordinary page is a link to the wall,
// not the wall: the page's own forms are still the crawl's.
func TestClassifyASignInWidgetDoesNotMakeThePageAWall(t *testing.T) {
	c := New(Options{})
	body := `<html><head><title>Docs</title></head><body>` +
		`<form method="post" action="/login"><input type="text" name="user">` +
		`<input type="password" name="pass"></form>` +
		`<h1>Docs</h1><form method="get" action="/search"><input type="text" name="q"></form>` +
		`</body></html>`
	verdict := c.Classify(Input{
		URL:        "https://docs.example/",
		StatusCode: http.StatusOK,
		Body:       body,
	})
	require.Equal(t, KindPage, verdict.Kind, verdict.Reason)
	require.False(t, verdict.SkipForms())
}

// A sign-in form whose action names signing in is the wall even when the page
// is titled something else: Rails serves it at /users/sign_in.
func TestClassifyASignInActionNamesTheWall(t *testing.T) {
	c := New(Options{})
	body := `<html><head><title>Welcome</title></head><body>` +
		`<form method="post" action="/users/sign_in"><input type="email" name="user[email]">` +
		`<input type="password" name="user[password]"><button>Continue</button></form>` +
		`</body></html>`
	verdict := c.Classify(Input{
		URL:        "https://app.example/users/sign_in",
		StatusCode: http.StatusOK,
		Body:       body,
	})
	require.Equal(t, KindLoginWall, verdict.Kind, verdict.Reason)
	require.True(t, verdict.SkipForms())
}
