package navigation

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// a name with a label a strict lookup refuses still has its other labels read
// in their own script
func TestUnicodeHostnameReadsTheLabelsItCan(t *testing.T) {
	require.Equal(t, "my_shop.例子.中国", UnicodeHostname("my_shop.xn--fsqu00a.xn--fiqs8s"))
	require.Equal(t, "例子.中国", UnicodeHostname("xn--fsqu00a.xn--fiqs8s"))
	require.Equal(t, "example.com", UnicodeHostname("example.com"))
}

// a name with a label a strict lookup refuses still has its other labels
// converted to the form a browser requests
func TestAsciiHostPortReadsTheLabelsItCan(t *testing.T) {
	require.Equal(t, "my_shop.xn--fsqu00a.xn--fiqs8s", AsciiHostPort("my_shop.例子.中国"))
	require.Equal(t, "my_shop.xn--fsqu00a.xn--fiqs8s:8443", AsciiHostPort("my_shop.例子.中国:8443"))
	require.Equal(t, "xn--fsqu00a.xn--fiqs8s", AsciiHostPort("例子.中国"))
	require.Equal(t, "xn--fsqu00a.xn--fiqs8s:8443", AsciiHostPort("例子.中国:8443"))
	require.Equal(t, "my_shop.example.com", AsciiHostPort("my_shop.example.com"))
	require.Equal(t, "[::1]:8443", AsciiHostPort("[::1]:8443"))
}
