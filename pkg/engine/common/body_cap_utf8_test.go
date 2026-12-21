package common

import (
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
