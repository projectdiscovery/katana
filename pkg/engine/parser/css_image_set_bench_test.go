package parser

import (
	"fmt"
	"strings"
	"testing"
)

// The image-set() scan must visit each candidate once. A style attribute that
// repeats the prefix without ever closing the function is the shape that makes
// a per-candidate rescan of the remaining text expensive.
func BenchmarkCSSImageSetUnmatchedPrefixes(b *testing.B) {
	for _, size := range []int{2000, 4000, 8000} {
		css := strings.Repeat("image-set( ", size)
		b.Run(fmt.Sprintf("prefixes_%d", size), func(b *testing.B) {
			b.SetBytes(int64(len(css)))
			for i := 0; i < b.N; i++ {
				_ = cssImageSetReferences(css)
			}
		})
	}
}

// The same measurement on a long attribute whose functions all close, which is
// what a page normally carries.
func BenchmarkCSSImageSetClosedCandidates(b *testing.B) {
	for _, size := range []int{500, 1000, 2000} {
		css := strings.Repeat(`image-set("/a.png" 1x, "/b.png" 2x) `, size)
		b.Run(fmt.Sprintf("candidates_%d", size), func(b *testing.B) {
			b.SetBytes(int64(len(css)))
			for i := 0; i < b.N; i++ {
				_ = cssImageSetReferences(css)
			}
		})
	}
}
