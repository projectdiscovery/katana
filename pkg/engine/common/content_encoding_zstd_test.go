package common

import (
	"bytes"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/require"
)

// zstdWithWindow compresses page in a frame that declares the given window, the
// way a server streaming a page does.
func zstdWithWindow(t *testing.T, page string, window int) []byte {
	t.Helper()

	var buf bytes.Buffer
	encoder, err := zstd.NewWriter(&buf, zstd.WithWindowSize(window))
	require.NoError(t, err)
	_, err = encoder.Write([]byte(page))
	require.NoError(t, err)
	require.NoError(t, encoder.Close())
	return buf.Bytes()
}

// TestZstdFrameWindowIsNotTheReadLimit covers the ordinary zstd page: a server
// streams a page smaller than the crawl's read limit inside a frame that
// declares a larger window. The window is not the body, so the page has to
// decode; before this it was rejected with "window size exceeded" and the page
// yielded no links.
func TestZstdFrameWindowIsNotTheReadLimit(t *testing.T) {
	page := "<html><body><a href=\"/x\">x</a>" + strings.Repeat("<!-- filler -->", 20000) + "</body></html>"
	wire := zstdWithWindow(t, page, 8<<20)

	decoded, ok, err := DecodeContentEncoding(wire, "zstd", 4<<20)

	require.NoError(t, err, "an ordinary zstd page was rejected")
	require.True(t, ok)
	require.Equal(t, page, string(decoded))
}

// TestZstdBodyIsStillCutAtTheReadLimit covers the other side: the window is
// generous, the body is not. A page larger than the crawl's read limit is cut
// at that limit, as an uncompressed body is.
func TestZstdBodyIsStillCutAtTheReadLimit(t *testing.T) {
	page := strings.Repeat("<a href=\"/x\">link</a>", 40000)
	wire := zstdWithWindow(t, page, 8<<20)

	decoded, ok, err := DecodeContentEncoding(wire, "zstd", 4096)

	require.NoError(t, err)
	require.True(t, ok)
	require.Len(t, decoded, 4096)
	require.Equal(t, page[:4096], string(decoded))
}

// TestZstdFrameBeyondTheWindowBudgetIsRejected covers a frame that asks for
// more memory than the decoder will give it: it is refused rather than
// allocated, and the caller keeps the bytes it read off the wire.
func TestZstdFrameBeyondTheWindowBudgetIsRejected(t *testing.T) {
	page := strings.Repeat("x", 1<<20)
	wire := zstdWithWindow(t, page, 128<<20)

	decoded, ok, err := DecodeContentEncoding(wire, "zstd", 0)

	require.Error(t, err, "a frame past the decoder's window budget was accepted")
	require.False(t, ok)
	require.Equal(t, wire, decoded, "the caller did not get the wire bytes back")
}

// TestZstdTinyFrameWithAWindowPastTheBudgetIsRefused covers a frame of a few
// bytes that declares a 64 MiB window: the decoder would allocate that window
// before any output, so it is refused and the wire bytes are kept.
func TestZstdTinyFrameWithAWindowPastTheBudgetIsRefused(t *testing.T) {
	// 64 MiB window (descriptor 0x80), then one last raw block holding "hello"
	frame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x80, 0x29, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o'}

	decoded, ok, err := DecodeContentEncoding(frame, "zstd", 4<<20)

	require.Error(t, err, "a tiny frame declaring a 64 MiB window was accepted")
	require.False(t, ok)
	require.Equal(t, frame, decoded)
}
