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
