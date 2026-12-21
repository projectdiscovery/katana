package common

import (
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
)

// The body cap is a byte count, and a page is UTF-8. Cutting at a byte that
// lands inside a multi-byte character leaves half of one, and the JSON writer
// replaces it, so the last character of a capped page changes.
func TestCappedBodyDoesNotSplitACharacter(t *testing.T) {
	body := strings.Repeat("a", 9) + "é" + strings.Repeat("b", 4)
	result := &output.Result{Response: &navigation.Response{Body: body, Raw: "HTTP/1.1 200 OK\r\n\r\n" + body}}

	CapResponseBody(result, 10)

	require.True(t, utf8.ValidString(result.Response.Body), "a capped body must stay valid UTF-8: %q", result.Response.Body)
	require.Equal(t, strings.Repeat("a", 9), result.Response.Body)
	require.True(t, utf8.ValidString(result.Response.Raw), "a capped raw response must stay valid UTF-8")
	require.Equal(t, "HTTP/1.1 200 OK\r\n\r\n"+strings.Repeat("a", 9), result.Response.Raw,
		"the raw dump keeps its headers and the same body bytes the body field carries")
}

// A hybrid crawl stores page.HTML() in Response.Body, and that string is UTF-8
// even when the page was served as GBK or latin-1. The body cap must still cut
// it on a character boundary; only the raw dump, which carries the bytes as
// served, follows the declared charset.
func TestCappedBodyFollowsTheBodyEncodingNotTheDeclaredCharset(t *testing.T) {
	body := strings.Repeat("a", 9) + "é" + strings.Repeat("b", 4)
	header := http.Header{}
	header.Set("Content-Type", "text/html; charset=gbk")
	result := &output.Result{Response: &navigation.Response{
		Body:       body,
		BodyIsUTF8: true,
		Raw:        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=gbk\r\n\r\n" + body,
		Resp:       &http.Response{StatusCode: http.StatusOK, Header: header},
	}}

	CapResponseBody(result, 10)

	require.True(t, utf8.ValidString(result.Response.Body),
		"a capped body must stay valid UTF-8 even when the header names another charset: %q", result.Response.Body)
	require.Equal(t, strings.Repeat("a", 9), result.Response.Body)
	// The raw dump holds the bytes as served, so it keeps the charset rule and
	// is cut at the byte limit, not on a rune boundary.
	require.Equal(t, body[:10], result.Response.Raw[strings.Index(result.Response.Raw, "\r\n\r\n")+4:])
}

// A response that declares another charset keeps the last byte of the cap.
// Hybrid reports response header names as the browser sends them, which is
// lower case over HTTP/2, so the lookup has to ignore case too.
func TestCappedBodyReadsContentTypeRegardlessOfCase(t *testing.T) {
	body := "<p>Stra\xdf\xa0Nr.</p>"
	for _, header := range []string{"Content-Type", "content-type"} {
		t.Run(header, func(t *testing.T) {
			result := &output.Result{Response: &navigation.Response{
				Body: body,
				Raw:  "HTTP/1.1 200 OK\r\n" + header + ": text/html; charset=iso-8859-1\r\n\r\n" + body,
				Resp: &http.Response{Header: http.Header{header: {"text/html; charset=iso-8859-1"}}},
			}}

			CapResponseBody(result, 8)

			require.Equal(t, body[:8], result.Response.Body,
				"a latin-1 body cut after its last character keeps that character")
			require.Equal(t, "HTTP/1.1 200 OK\r\n"+header+": text/html; charset=iso-8859-1\r\n\r\n"+body[:8], result.Response.Raw,
				"the raw dump keeps the same body bytes as the body field")
		})
	}
}

// A binary body whose type is on the response keeps the bytes the cap read,
// as the base did: a cut is not between characters there.
func TestCappedBinaryBodyKeepsItsBytes(t *testing.T) {
	body := "abc\xc3\xa9xyz"
	result := &output.Result{Response: &navigation.Response{
		Body: body,
		Raw:  "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n" + body,
		Resp: &http.Response{Header: http.Header{"Content-Type": {"image/png"}}},
	}}

	CapResponseBody(result, 4)

	require.Equal(t, body[:4], result.Response.Body)
	require.Equal(t, "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n"+body[:4], result.Response.Raw)
}

// Hybrid stores the browser's serialized DOM as the body, which is UTF-8 under
// any charset the header declares, so a cut inside a character backs off.
func TestCappedHybridBodyIsCutOnARuneBoundaryUnderALegacyLabel(t *testing.T) {
	body := "<p>caf\xc3\xa9 au lait"
	result := &output.Result{Response: &navigation.Response{
		Body:       body,
		BodyIsUTF8: true,
		Resp:       &http.Response{Header: http.Header{"Content-Type": {"text/html; charset=iso-8859-1"}}},
	}}

	CapResponseBody(result, 7)

	require.Equal(t, "<p>caf", result.Response.Body)
}

// The headless engine stores the bytes as served, so a windows-1252 body whose
// bytes across the cut happen to form a UTF-8 character keeps its whole last
// character, as the base did.
func TestCappedServedBodyKeepsItsLastCharacterUnderALegacyLabel(t *testing.T) {
	body := "aaa\xd6\xb4zz"
	result := &output.Result{Response: &navigation.Response{
		Body: body,
		Resp: &http.Response{Header: http.Header{"Content-Type": {"text/html; charset=windows-1252"}}},
	}}

	CapResponseBody(result, 4)

	require.Equal(t, "aaa\xd6", result.Response.Body)
}
