package parser

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/stretchr/testify/require"
)

// A sign-in wall's form is the wall itself: with -aff the button's formaction
// would post the wall's own fields back to the page that refused them. The
// classifier marks that page with resp.SkipForms, and parseForms reads it, so
// the formaction parser has to read it too.
func TestFormactionParserSkipsASignInWallsForm(t *testing.T) {
	base, err := url.Parse("https://example.com/login")
	require.NoError(t, err)
	documentReader, err := goquery.NewDocumentFromReader(strings.NewReader(
		`<form action="/session" method="POST"><input type="text" name="user"><input type="password" name="pass"><button formaction="/session?next=/admin">Sign in</button></form>`))
	require.NoError(t, err)
	resp := &navigation.Response{
		Resp:      &http.Response{Request: &http.Request{URL: base}},
		Reader:    documentReader,
		SkipForms: true,
	}

	requests := bodyButtonFormactionTagParser(true, nil, false)(resp)
	require.Empty(t, requests, "a sign-in wall's form is not submitted, formaction included")
}
