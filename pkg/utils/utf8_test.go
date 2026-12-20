package utils

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestTrimToRuneBoundaryDoesNotSplitACharacter(t *testing.T) {
	body := strings.Repeat("a", 9) + "é" + strings.Repeat("b", 4)

	require.Equal(t, strings.Repeat("a", 9), TrimToRuneBoundary(body, 10),
		"a limit inside a two-byte character cuts before it")
	require.Equal(t, body, TrimToRuneBoundary(body, len(body)), "a limit past the end keeps the body")
	require.Equal(t, "", TrimToRuneBoundary(body, 0))
	require.True(t, utf8.ValidString(TrimToRuneBoundary(strings.Repeat("é", 5), 7)),
		"a limit inside a run of two-byte characters still cuts on a boundary")
}

func TestTrimIncompleteRuneDropsOnlyATornCharacter(t *testing.T) {
	torn := strings.Repeat("a", 9) + "\xc3"
	require.Equal(t, strings.Repeat("a", 9), TrimIncompleteRune(torn), "half of a character goes")

	// a body in another charset is left alone: its bytes are not UTF-8 to begin
	// with, and trimming them would drop characters the decoder still needs
	gbk := string([]byte{0xd6, 0xd0, 0xce, 0xc4})
	require.Equal(t, gbk, TrimIncompleteRune(gbk))
	require.Equal(t, "plain", TrimIncompleteRune("plain"))
}
