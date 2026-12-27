package common

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/katana/pkg/engine/common/classify"
	"github.com/projectdiscovery/katana/pkg/navigation"
)

func verdictOf(t *testing.T, status int, headers map[string]string, body string) classify.Verdict {
	t.Helper()
	shared := &Shared{pageClassifier: classify.New(classify.Options{})}
	req := &navigation.Request{URL: "https://shop.example/api/orders"}
	resp := &navigation.Response{StatusCode: status, Headers: headers, Body: body}
	return shared.PageVerdict(req, resp)
}

// The standard engine keeps header names as net/http spells them, so the
// Content-Type of a script has to be found under that name: a client-side
// error template inside a script is not an error page.
func TestPageVerdictReadsTheCanonicalContentType(t *testing.T) {
	body := `document.write('<title>Page not found</title><h1>Page not found</h1><a href="/search">Search</a>')`
	for _, name := range []string{"Content-Type", "content-type"} {
		verdict := verdictOf(t, 200, map[string]string{name: "application/javascript"}, body)
		require.Equal(t, classify.KindPage, verdict.Kind, "header %s: %s", name, verdict.Reason)
	}
	// both spellings: the lower-case one wins, as the old lookup did
	verdict := verdictOf(t, 200, map[string]string{
		"content-type": "application/json",
		"Content-Type": "text/html",
	}, body)
	require.Equal(t, classify.KindPage, verdict.Kind)
	require.Equal(t, "not a document", verdict.Reason)
	// without the header the body is read as a document, as before
	verdict = verdictOf(t, 200, nil, body)
	require.Equal(t, classify.KindSoftNotFound, verdict.Kind)
}
