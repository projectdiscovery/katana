package utils

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Hostile scripts must be scanned in linear time. The bound is far above the
// linear cost (tens of milliseconds for 2 MB) and far below the quadratic one.
func TestSourceMapURLLinearScan(t *testing.T) {
	bt := "\x60"
	patterns := []string{"/* a ", bt + "x ", "\"a\n", "/x\n", "a\n", "// a\n", bt + "$" + "{", "\"\\", "/[", "/* a */ "}
	for _, p := range patterns {
		body := strings.Repeat(p, (2<<20)/len(p))
		start := time.Now()
		got := SourceMapURL(nil, body)
		elapsed := time.Since(start)
		require.Empty(t, got, "pattern %q", p)
		require.Less(t, elapsed, 5*time.Second, "pattern %q took %s", p, elapsed)
	}

	body := strings.Repeat("/* a ", (2<<20)/5) + "\n//# sourceMappingURL=real.map\n"
	require.Equal(t, "real.map", SourceMapURL(nil, body))
}
