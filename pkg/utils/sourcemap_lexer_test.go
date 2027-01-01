package utils

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSourceMapURLRegexAfterParenOrComment(t *testing.T) {
	// A regex literal after the ')' of a control header, or after a comment,
	// must not be read as code, so a '/*' inside it opens no comment.
	require.Equal(t, "a.map", SourceMapURL(nil, "if(x)/[/*]/.test(y);\n//# sourceMappingURL=a.map\n/* end */"))
	require.Equal(t, "a.map", SourceMapURL(nil, "if(x)/[/*]/.test(y);\n/*# sourceMappingURL=a.map */"))
	require.Equal(t, "a.map", SourceMapURL(nil, "const re = /* note */ /[/*]/;\n/*# sourceMappingURL=a.map */"))
	require.Equal(t, "a.map", SourceMapURL(nil, "if /* cond */ (x) /[/*]/.test(y);\n/*# sourceMappingURL=a.map */"))
	require.Equal(t, "a.map", SourceMapURL(nil, "while (x) // c\n/[/*]/.test(y);\n//# sourceMappingURL=a.map\n/* end */"))
	require.Equal(t, "a.map", SourceMapURL(nil, "for (;;) /[/*]/.test(y);\n//# sourceMappingURL=a.map\n/* end */"))
	require.Equal(t, "a.map", SourceMapURL(nil, "with (o) /[/*]/.test(y);\n/*# sourceMappingURL=a.map */"))

	// Division after a call or a grouping stays division (if misread as a
	// regex, the '/' inside the string would close the fake regex and leave
	// the backtick unquoted, swallowing the real directive).
	require.Equal(t, "a.map", SourceMapURL(nil, "(a+b)/c;\n//# sourceMappingURL=a.map"))
	require.Equal(t, "a.map", SourceMapURL(nil, "const x = (a+b)/c; var s = \"/\x60\";\n//# sourceMappingURL=a.map\n\x60"))
	require.Equal(t, "a.map", SourceMapURL(nil, "const x = f(a)/2; var s = \"/\x60\";\n/*# sourceMappingURL=a.map */\n\x60"))
	require.Equal(t, "a.map", SourceMapURL(nil, "f(x)/y/z;\n//# sourceMappingURL=a.map"))

	// Property names matching control keywords (after '.' or '?.') are method
	// calls, not control headers, so '/' after their ')' stays division.
	require.Equal(t, "real.map", SourceMapURL(nil, "const x = o.if(a)/c; var s = \"/\x60\";\n//# sourceMappingURL=real.map\n\x60"))
	require.Equal(t, "real.map", SourceMapURL(nil, "const x = o.while(a)/c; var s = \"/\x60\";\n//# sourceMappingURL=real.map\n\x60"))
	require.Equal(t, "real.map", SourceMapURL(nil, "const r = x.while(y)/z; var s = \"/\x60\";\n//# sourceMappingURL=real.map\n\x60"))
	require.Equal(t, "real.map", SourceMapURL(nil, "const x = o?.for(a)/c; var s = \"/\x60\";\n//# sourceMappingURL=real.map\n\x60"))
	require.Equal(t, "real.map", SourceMapURL(nil, "const x = o.with(a)/c; var s = \"/\x60\";\n/*# sourceMappingURL=real.map */\n\x60"))
	require.Equal(t, "real.map", SourceMapURL(nil, "const x = {if: (a)/c}; var s = \"/\x60\";\n//# sourceMappingURL=real.map\n\x60"))
	require.Equal(t, "real.map", SourceMapURL(nil, "const x = o.return/c; var s = \"/\x60\";\n//# sourceMappingURL=real.map\n\x60"))
}

func TestSourceMapURLNonASCIIIdentifierDivision(t *testing.T) {
	body := "const π = 1; const x = π / 2; const s = \"/\x60\";\n//# sourceMappingURL=real.map\nconst t = \x60x\x60;"
	require.Equal(t, "real.map", SourceMapURL(nil, body))
}

func TestSourceMapURLTrailingDecimalDivision(t *testing.T) {
	body := "const n = 1. / 2; const s = \"/\x60\";\n//# sourceMappingURL=real.map\nconst t = \x60x\x60;"
	require.Equal(t, "real.map", SourceMapURL(nil, body))
	require.Equal(t, "real.map", SourceMapURL(nil, "const n = 1..toString() / 2; const s = \"/\x60\";\n//# sourceMappingURL=real.map\nconst t = \x60x\x60;"))
}

func TestSourceMapURLLabeledBlockRegex(t *testing.T) {
	body := "label: {} /[/*]/.test(x);\n//# sourceMappingURL=real.map\n/* end */"
	require.Equal(t, "real.map", SourceMapURL(nil, body))
	require.Equal(t, "real.map", SourceMapURL(nil, "const y = 1\nlabel: {} /[/*]/.test(x);\n//# sourceMappingURL=real.map\n/* end */"))
	require.Equal(t, "real.map", SourceMapURL(nil, "const o = { a: {} }; const z = o / 2; const s = \"/\x60\";\n//# sourceMappingURL=real.map\nconst t = \x60x\x60;"))
}

func TestSourceMapURLNestedTemplateDivision(t *testing.T) {
	body := "function f() { const t = \x60${\x60x\x60 / \"/\x60\"}\x60; }\n//# sourceMappingURL=real.map\nconst b = \x60x\x60;"
	require.Equal(t, "real.map", SourceMapURL(nil, body))
}

func TestSourceMapURLBoundedMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates large inputs")
	}
	directive := "\n//# sourceMappingURL=real.map\n"
	cases := []struct {
		name     string
		body     string
		want     string
		maxBytes int64
	}{
		{
			name:     "4 MiB no directive",
			body:     strings.Repeat("var value = 1;\n", (4<<20)/15),
			want:     "",
			maxBytes: 4 << 10,
		},
		{
			name:     "4 MiB plain code",
			body:     strings.Repeat("var value = 1;\n", (4<<20)/15) + directive,
			want:     "real.map",
			maxBytes: 16 << 10,
		},
		{
			name:     "4 MiB unterminated block",
			body:     strings.Repeat("/* a ", (4<<20)/5) + directive,
			want:     "real.map",
			maxBytes: 16 << 10,
		},
		{
			name:     "4 MiB unterminated string",
			body:     strings.Repeat("\"a\n", (4<<20)/3) + directive,
			want:     "real.map",
			maxBytes: 16 << 10,
		},
		{
			name:     "1 MiB nested templates",
			body:     strings.Repeat("\x60${", (1<<20)/3) + directive,
			want:     "real.map",
			maxBytes: 256 << 10,
		},
		{
			name:     "4 MiB nested parens",
			body:     strings.Repeat("(", 4<<20) + directive,
			want:     "real.map",
			maxBytes: 16 << 10,
		},
		{
			name:     "4 MiB escaped line continuations",
			body:     strings.Repeat("\\\"\\\n", (4<<20)/4) + directive,
			want:     "real.map",
			maxBytes: 16 << 10,
		},
		{
			name:     "4 MiB nested braces",
			body:     strings.Repeat("{", 4<<20) + directive,
			want:     "real.map",
			maxBytes: 16 << 10,
		},
	}
	for _, tc := range cases {
		start := time.Now()
		got := SourceMapURL(nil, tc.body)
		elapsed := time.Since(start)
		require.Equal(t, tc.want, got, tc.name)
		require.Less(t, elapsed, 10*time.Second, tc.name)

		bres := testing.Benchmark(func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if SourceMapURL(nil, tc.body) != tc.want {
					b.Fatal("unexpected result")
				}
			}
		})
		bytesPerOp := bres.AllocedBytesPerOp()
		allocsPerOp := bres.AllocsPerOp()
		t.Logf("%s: input=%d B/op=%d allocs/op=%d elapsed=%s", tc.name, len(tc.body), bytesPerOp, allocsPerOp, elapsed)
		require.LessOrEqual(t, bytesPerOp, tc.maxBytes, tc.name)
	}
}
