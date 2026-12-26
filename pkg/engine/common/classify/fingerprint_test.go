package classify

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A character whose lower case takes more bytes than itself used to shift every
// offset found in the folded body, and slicing the original at those offsets ran
// past its end: one such page ended the crawl with a panic.
func TestStripElementDoesNotPanicOnALowercaseThatGrows(t *testing.T) {
	// Ⱥ (U+023A) is two bytes, its lower case ⱥ (U+2C65) is three
	body := "<p>Ⱥ</p><script>evil()</script>"

	require.NotPanics(t, func() { _ = stripElement(body, "script") })
	require.Equal(t, "<p>Ⱥ</p>", stripElement(body, "script"))
}

// The fold is ASCII only, so a non-ASCII byte is never touched.
func TestLowerASCIIKeepsNonASCIIBytes(t *testing.T) {
	require.Equal(t, "script", lowerASCII("SCRIPT"))
	require.Equal(t, "Ⱥabc", lowerASCII("ȺABC"))
	require.Equal(t, "日本語", lowerASCII("日本語"))
}
