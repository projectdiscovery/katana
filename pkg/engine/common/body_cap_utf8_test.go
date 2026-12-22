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
		Body: body,
		Raw:  "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=gbk\r\n\r\n" + body,
		Resp: &http.Response{StatusCode: http.StatusOK, Header: header},
	}}

	CapResponseBody(result, 10)

	require.True(t, utf8.ValidString(result.Response.Body),
		"a capped body must stay valid UTF-8 even when the header names another charset: %q", result.Response.Body)
	require.Equal(t, strings.Repeat("a", 9), result.Response.Body)
	// The raw dump holds the bytes as served, so it keeps the charset rule and
	// is cut at the byte limit, not on a rune boundary.
	require.Equal(t, body[:10], result.Response.Raw[strings.Index(result.Response.Raw, "\r\n\r\n")+4:])
}
