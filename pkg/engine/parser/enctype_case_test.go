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

// enctype is an enumerated attribute, so its value is matched without regard to
// case. A form written MULTIPART/FORM-DATA is a multipart form, and sending its
// fields urlencoded under a multipart content type produces a request no server
// can parse.
func TestFormEnctypeIsMatchedWithoutCase(t *testing.T) {
	base, err := url.Parse("https://example.com/")
	require.NoError(t, err)

	for _, encType := range []string{"multipart/form-data", "MULTIPART/FORM-DATA", "Multipart/Form-Data"} {
		documentReader, err := goquery.NewDocumentFromReader(strings.NewReader(
			`<form action="/upload" method="POST" enctype="` + encType + `"><input type="text" name="a" value="1"></form>`))
		require.NoError(t, err)
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: base}}, Reader: documentReader}

		requests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, requests, 1, encType)
		require.True(t, strings.HasPrefix(requests[0].Headers["Content-Type"], "multipart/form-data"), encType)
		require.Contains(t, requests[0].Body, `name="a"`, encType)

		// the formaction parser makes its own multipart decision
		documentReader, err = goquery.NewDocumentFromReader(strings.NewReader(
			`<form method="POST"><input type="text" name="a" value="1"><button formaction="/upload" formenctype="` + encType + `">GO</button></form>`))
		require.NoError(t, err)
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: base}}, Reader: documentReader}
		requests = bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, requests, 1, encType)
		require.True(t, strings.HasPrefix(requests[0].Headers["Content-Type"], "multipart/form-data"), encType)
		require.Contains(t, requests[0].Body, `name="a"`, encType)
	}
}
