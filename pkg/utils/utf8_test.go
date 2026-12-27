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

// An invalid byte before the cut means the bytes at the cut are not a torn
// character: the byte cap the base kept stands, rather than dropping a byte the
// cap had kept.
func TestTrimToRuneBoundaryKeepsTheCapAfterAnInvalidByte(t *testing.T) {
	body := "A\xffB\xc3\xa9Z"
	require.Equal(t, "A\xffB\xc3", TrimToRuneBoundary(body, 4),
		"an invalid byte earlier in the cap leaves the byte cap in place")

	// the same cut without the invalid byte still lands on the boundary
	require.Equal(t, "caf", TrimToRuneBoundary("caf\xc3\xa9rest", 4))
}

// A run of bytes that is not UTF-8 is not a torn character: the back-off stops
// after utf8.UTFMax-1 bytes, so a long invalid run is cut where the limit fell
// instead of collapsing to nothing.
func TestTrimToRuneBoundaryStopsAfterOneCharacter(t *testing.T) {
	run := strings.Repeat("\x89", 1000)

	require.Len(t, TrimToRuneBoundary(run, 500), 500, "an invalid run keeps the limit")
	require.Equal(t, run[:500], TrimToRuneBoundary(run, 500))

	// a four-byte character cut in the middle lands before it
	require.Equal(t, "aaaa", TrimToRuneBoundary("aaaa😀bbbb", 7))

	// a body whose first character is cut lands before it, at the start
	require.Equal(t, "", TrimToRuneBoundary("日本語テキスト", 2))

	// a GBK run cut inside a character keeps the bytes it was cut at
	gbk := strings.Repeat("\xd6\xd0", 100)
	require.Len(t, TrimToRuneBoundary(gbk, 151), 151)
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

// The charset decision reads the same -mrs tail, so the two rules are one
// helper. They agree on a body that is UTF-8, and differ only on a lone high
// byte after an ASCII prefix: the body being written out drops it, the body
// being classified keeps it as a character of another charset.
func TestTrimRulesShareTheTornTailDecision(t *testing.T) {
	torn := "日本語" + "\xe8\xaa"
	require.Equal(t, "日本語", TrimIncompleteRune(torn))
	require.Equal(t, "日本語", trimPartialRune(torn))

	latin1 := "caf\xe9"
	require.Equal(t, "caf", TrimIncompleteRune(latin1), "the body is written out, so half a character goes")
	require.Equal(t, latin1, trimPartialRune(latin1), "the body is classified, so the byte can be latin-1's e-acute")
}

// A byte at the cut that belongs to no character is not a torn character: the
// limit stays where it fell, and the complete text before it is kept.
func TestTrimToRuneBoundaryKeepsACompleteCharacterAtTheCut(t *testing.T) {
	require.Equal(t, "A", TrimToRuneBoundary("A\x89B", 1), "the stray byte is not part of A")
	require.Equal(t, "A\x89", TrimToRuneBoundary("A\x89B", 2), "the stray byte is kept when the cut is past it")
}

// A byte cap is a byte count, and a lone high byte at the end of a body is a
// whole character in a charset that uses one byte per character. Trimming it as
// a torn UTF-8 character loses the last character of the page.
func TestTrimCappedBodyLeavesAnotherCharsetAlone(t *testing.T) {
	latin1 := []byte("caf\xe9")
	require.Equal(t, latin1, TrimCappedBody(latin1, "text/html; charset=iso-8859-1"))

	// a body read as UTF-8 still loses a character the cut left in half
	torn := []byte("caf\xc3")
	require.Equal(t, []byte("caf"), TrimCappedBody(torn, "text/html; charset=utf-8"))

	// a body that declares nothing is read as UTF-8, and the charset the reader
	// falls back to for its invalid tail is not a declaration of the page's
	require.Equal(t, []byte("caf"), TrimCappedBody(torn, "text/html"),
		"an unlabelled body is UTF-8, and its torn character is still dropped")
	require.Equal(t, "caf", TrimCappedBodyToLimit("caf\xc3\xa9rest", 4, "text/html"),
		"an unlabelled body is cut on the character boundary like any UTF-8 page")
}

// A UTF-8 page can still be served with a legacy label. If the cap cuts a
// character in half, the bytes before the torn tail are valid UTF-8, so the
// torn byte is still half a character and goes.
func TestTrimCappedBodyTrimsATornTailOnALabeledUTF8Page(t *testing.T) {
	const label = "text/html; charset=iso-8859-1"
	const valid = "<p>caf\xc3\xa9</p><p>"
	torn := valid + "\xc3"
	require.Equal(t, []byte(valid), TrimCappedBody([]byte(torn), label),
		"a labeled UTF-8 page drops the torn byte")
	require.Equal(t, valid, TrimCappedBodyToLimit(torn+"\xa0x", len(torn), label),
		"the cap trims the torn byte of a labeled UTF-8 page")
}

func TestTrimCappedBodyToLimitLeavesAnotherCharsetAlone(t *testing.T) {
	// 0xc3 is a whole character in latin-1 and the lead byte of a two-byte UTF-8
	// character, so a UTF-8 reading backs off over it and drops it.
	body := "caf\xe9 \xc3\xb0x"
	require.Equal(t, "caf\xe9 \xc3", TrimCappedBodyToLimit(body, 6, "text/html; charset=iso-8859-1"))

	// the same cut on a UTF-8 body still stops before the split character
	utf8Body := "caf\xc3\xa9rest"
	require.Equal(t, "caf", TrimCappedBodyToLimit(utf8Body, 4, "text/html; charset=utf-8"))
}

// TestTrimCappedBodyLeavesBinaryAlone pins that a body that is not text is not
// trimmed at a rune boundary: the cut is not between characters there, so the
// bytes the cap kept are the ones the read produced, as they were before the
// rune trimming existed.
func TestTrimCappedBodyLeavesBinaryAlone(t *testing.T) {
	body := []byte("caf\xc3")
	require.Equal(t, body, TrimCappedBody(body, "application/octet-stream"))
	require.Equal(t, body, TrimCappedBody(body, "image/png"))

	// a complete character across the limit is what the guard has to keep
	require.Equal(t, "caf\xc3", TrimCappedBodyToLimit("caf\xc3\xa9rest", 4, "application/octet-stream"))
	require.Equal(t, "caf\xc3", TrimCappedBodyToLimit("caf\xc3\xa9rest", 4, "image/png"))

	// an untyped body that sniffs as binary keeps its bytes too
	nul := []byte("A\x00\xc3")
	require.Equal(t, nul, TrimCappedBody(nul, ""))
	require.Equal(t, "A\x00\xc3", TrimCappedBodyToLimit("A\x00\xc3\xa9Z", 3, ""))
}
