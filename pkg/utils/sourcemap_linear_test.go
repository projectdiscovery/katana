package utils

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Hostile scripts must be scanned in linear time. Every pattern includes a
// trailing directive so it reaches the lexer instead of returning early. The
// bound is far above the linear cost (tens of milliseconds for 2 MB) and far
// below the quadratic one.
func TestSourceMapURLLinearScan(t *testing.T) {
	bt := "\x60"
	directive := "\n//# sourceMappingURL=real.map\n"
	patterns := []string{
		"/* a ",
		bt + "x ",
		"\"a\n",
		"/x\n",
		"a\n",
		"// a\n",
		bt + "$" + "{",
		"\"\\",
		"\\\"\\\n",
		"/[",
		"/* a */ ",
	}
	for _, p := range patterns {
		body := strings.Repeat(p, (2<<20)/len(p)) + directive
		start := time.Now()
		got := SourceMapURL(nil, body)
		elapsed := time.Since(start)
		require.Equal(t, "real.map", got, "pattern %q", p)
		require.Less(t, elapsed, 5*time.Second, "pattern %q took %s", p, elapsed)
	}
}
