package utils

import (
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"
)

var htmlFormExample = `<html>
<head>
	<title>HTML Form Test</title>
</head>
<body>
	<form method="POST" action="/test">  
		<input type="text" name="firstname"><br> 
		<textarea name=textarea1></textarea> 
		<select name=select1></select> 
		<input type=text /> 
	</form>  
	<form method=post action=https://abs.example.com></form>
	<form action=//prel.example.com></form>
	<form action=\\unc.example.com></form>
	<form action=/root_rel></form>
	<form action=rel_path></form>
	<form></form>
</body>
</html>`

func TestParseFormFields(t *testing.T) {
	document, err := goquery.NewDocumentFromReader(strings.NewReader(htmlFormExample))
	require.NoError(t, err, "could not read document")

	document.Url, _ = url.Parse("https://example.com/path")
	forms := ParseFormFields(document)

	require.Equal(t, "https://example.com/test", forms[0].Action)
	require.Equal(t, "POST", forms[0].Method)
	require.Equal(t, "POST", forms[1].Method)
	require.Equal(t, "https://abs.example.com", forms[1].Action)
	require.Equal(t, "GET", forms[2].Method)
	require.Equal(t, "//prel.example.com", forms[2].Action)
	require.Equal(t, "GET", forms[3].Method)
	require.Equal(t, "\\\\unc.example.com", forms[3].Action)
	require.Equal(t, "GET", forms[4].Method)
	require.Equal(t, "https://example.com/root_rel", forms[4].Action)
	require.Equal(t, "GET", forms[5].Method)
	require.Equal(t, "https://example.com/path/rel_path", forms[5].Action)
	require.Equal(t, "GET", forms[6].Method)
	require.Equal(t, "https://example.com/path", forms[6].Action)
	require.Contains(t, forms[0].Parameters, "firstname")
	require.Contains(t, forms[0].Parameters, "textarea1")
	require.Contains(t, forms[0].Parameters, "select1")
	require.Equal(t, 3, len(forms[0].Parameters), "found more or less parameters than where present")
	require.Equal(t, 7, len(forms), "found more or less forms than where present")
}

func TestParseFormFieldsBaseHref(t *testing.T) {
	// a relative action resolves against the first <base href>, not the
	// request URL, matching how the page's own links are resolved
	document, err := goquery.NewDocumentFromReader(strings.NewReader(`<html>
<head><base href="https://cdn.example.com/assets/"></head>
<body>
	<form method="POST" action="/submit"><input type="text" name="q"></form>
	<form action="https://abs.example.com/post"></form>
</body>
</html>`))
	require.NoError(t, err, "could not read document")

	document.Url, _ = url.Parse("https://example.com/dir/page")
	forms := ParseFormFields(document)

	require.Equal(t, 2, len(forms), "found more or less forms than where present")
	require.Equal(t, "https://cdn.example.com/submit", forms[0].Action)
	require.Equal(t, "POST", forms[0].Method)
	require.Contains(t, forms[0].Parameters, "q")
	require.Equal(t, "https://abs.example.com/post", forms[1].Action)
}

func TestParseFormFieldsInvalidBaseHref(t *testing.T) {
	// an unusable base href falls back to the document URL
	document, err := goquery.NewDocumentFromReader(strings.NewReader(`<html>
<head><base href="javascript:alert(1)"></head>
<body><form action="/submit"></form></body>
</html>`))
	require.NoError(t, err, "could not read document")

	document.Url, _ = url.Parse("https://example.com/dir/page")
	forms := ParseFormFields(document)

	require.Equal(t, 1, len(forms), "found more or less forms than where present")
	require.Equal(t, "https://example.com/submit", forms[0].Action)
}

func TestParseFormFieldsBaseHrefInTemplate(t *testing.T) {
	// a <base> inside <template> is inert and must not be used
	document, err := goquery.NewDocumentFromReader(strings.NewReader(`<html>
<head><template><base href="https://inert.example.com/"></template></head>
<body><form action="/submit"></form></body>
</html>`))
	require.NoError(t, err, "could not read document")

	document.Url, _ = url.Parse("https://example.com/dir/page")
	forms := ParseFormFields(document)

	require.Equal(t, 1, len(forms), "found more or less forms than where present")
	require.Equal(t, "https://example.com/submit", forms[0].Action)
}

func TestParseFormFieldsBaseHrefFilename(t *testing.T) {
	// a relative action resolves against a filename base like a browser
	document, err := goquery.NewDocumentFromReader(strings.NewReader(`<html>
<head><base href="https://x.test/assets/index.html"></head>
<body>
	<form action="submit"></form>
	<form action="../up"></form>
</body>
</html>`))
	require.NoError(t, err, "could not read document")

	document.Url, _ = url.Parse("https://example.com/dir/page")
	forms := ParseFormFields(document)

	require.Equal(t, 2, len(forms), "found more or less forms than where present")
	require.Equal(t, "https://x.test/assets/submit", forms[0].Action)
	require.Equal(t, "https://x.test/up", forms[1].Action)
}

// a root-relative action takes the base's scheme and host, not its query or
// fragment; a query or fragment written in the action is kept
func TestParseFormFieldsBaseHrefRootRelativeDropsBaseQuery(t *testing.T) {
	for _, tc := range []struct{ action, want string }{
		{"/root", "https://cdn.example.com/root"},
		{"/root?z=2", "https://cdn.example.com/root?z=2"},
		{"/root#g", "https://cdn.example.com/root#g"},
	} {
		document, err := goquery.NewDocumentFromReader(strings.NewReader(`<html>
<head><base href="https://cdn.example.com/dir/?q=1#f"></head>
<body><form action="` + tc.action + `"><input name="a"></form></body>
</html>`))
		require.NoError(t, err, "could not read document")
		document.Url, _ = url.Parse("https://example.com/page")

		forms := ParseFormFields(document)
		require.Len(t, forms, 1)
		require.Equal(t, tc.want, forms[0].Action, "action %q", tc.action)
	}
}

// a whitespace-only <base href> is no base: the form resolves like a page
// without one
func TestParseFormFieldsWhitespaceBaseHrefIsIgnored(t *testing.T) {
	parse := func(head string) string {
		document, err := goquery.NewDocumentFromReader(strings.NewReader(`<html><head>` + head + `</head>
<body><form action="x"><input name="a"></form></body></html>`))
		require.NoError(t, err, "could not read document")
		document.Url, _ = url.Parse("https://example.com/a/b")
		forms := ParseFormFields(document)
		require.Len(t, forms, 1)
		return forms[0].Action
	}
	require.Equal(t, parse(""), parse(`<base href="   ">`))
}

// the method keyword of a form matches without regard to case, so the enctype
// the -fx output reports does not depend on how the attribute is spelled, and
// a GET form has none: its data set goes in the query, never in a body
func TestParseFormFieldsEnctypeIgnoresMethodCase(t *testing.T) {
	methodAndEnctype := func(attrs string) (string, string) {
		document, err := goquery.NewDocumentFromReader(strings.NewReader(`<html>
<body><form ` + attrs + `><input name="q"></form></body>
</html>`))
		require.NoError(t, err, "could not read document")
		document.Url, _ = url.Parse("https://example.com/page")
		forms := ParseFormFields(document)
		require.Len(t, forms, 1)
		return forms[0].Method, forms[0].Enctype
	}

	for _, spelling := range []string{"GET", "get", "Get", "gEt"} {
		method, enctype := methodAndEnctype(`method="` + spelling + `" action="/search"`)
		require.Equal(t, "GET", method, "method attribute %q", spelling)
		require.Empty(t, enctype, "a GET form carries no enctype, method attribute %q", spelling)
	}
	for _, spelling := range []string{"POST", "post", "Post", "pOsT"} {
		method, enctype := methodAndEnctype(`method="` + spelling + `" action="/save"`)
		require.Equal(t, "POST", method, "method attribute %q", spelling)
		require.Equal(t, "application/x-www-form-urlencoded", enctype, "method attribute %q", spelling)
	}
	// an enctype the page writes itself is reported as written, whatever the
	// method is spelled as
	_, enctype := methodAndEnctype(`method="get" enctype="text/plain" action="/search"`)
	require.Equal(t, "text/plain", enctype)
}
