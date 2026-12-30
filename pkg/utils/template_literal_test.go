package utils

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestExtractRelativeEndpointsBlockComments(t *testing.T) {
	// a closed comment does not cut the scan: the literal after it is resolved
	require.Equal(t, []string{"/api/items/"},
		ExtractRelativeEndpoints("`${x}` /* note */ fetch(`/api/items/${id}`)"))
	// an unclosed comment keeps the endpoints written in its tail
	require.Equal(t, []string{"/api/users/", "/static/app.js"},
		ExtractRelativeEndpoints("fetch(`/api/users/${id}`) /* unclosed \"/static/app.js\""))
}

func TestExtractRelativeEndpointsUnclosedBlockCommentsStayLinear(t *testing.T) {
	// each "/*" has no "*/" after it: handing the bytes back one at a time
	// made every one of them search the same tail again
	data := "`${x}`" + strings.Repeat("/*x", 117000)
	start := time.Now()
	ExtractRelativeEndpoints(data)
	require.Less(t, time.Since(start), 2*time.Second)
}
