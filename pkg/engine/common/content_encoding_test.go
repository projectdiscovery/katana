package common

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	"github.com/stretchr/testify/require"
)

func gzipped(t *testing.T, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	_, err := writer.Write([]byte(data))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return buf.Bytes()
}

func zlibbed(t *testing.T, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := zlib.NewWriter(&buf)
	_, err := writer.Write([]byte(data))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return buf.Bytes()
}

func deflated(t *testing.T, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer, err := flate.NewWriter(&buf, flate.DefaultCompression)
	require.NoError(t, err)
	_, err = writer.Write([]byte(data))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return buf.Bytes()
}

func brotlied(t *testing.T, data string) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer := brotli.NewWriter(&buf)
	_, err := writer.Write([]byte(data))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return buf.Bytes()
}

func zstded(t *testing.T, data string, options ...zstd.EOption) []byte {
	t.Helper()
	var buf bytes.Buffer
	writer, err := zstd.NewWriter(&buf, options...)
	require.NoError(t, err)
	_, err = writer.Write([]byte(data))
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	return buf.Bytes()
}

func TestDecodeContentEncoding(t *testing.T) {
	const page = `<html><body><a href="/next">next</a></body></html>`

	t.Run("gzip", func(t *testing.T) {
		decoded, ok, err := DecodeContentEncoding(gzipped(t, page), "gzip", 0)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, page, string(decoded))
	})

	t.Run("x-gzip and a padded, upper case header", func(t *testing.T) {
		decoded, ok, err := DecodeContentEncoding(gzipped(t, page), " X-GZIP ", 0)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, page, string(decoded))
	})

	t.Run("brotli", func(t *testing.T) {
		decoded, ok, err := DecodeContentEncoding(brotlied(t, page), "br", 0)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, page, string(decoded))
	})

	t.Run("zstd", func(t *testing.T) {
		decoded, ok, err := DecodeContentEncoding(zstded(t, page), "zstd", 0)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, page, string(decoded))
	})

	t.Run("deflate with a zlib wrapper", func(t *testing.T) {
		decoded, ok, err := DecodeContentEncoding(zlibbed(t, page), "deflate", 0)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, page, string(decoded))
	})

	t.Run("deflate without a wrapper", func(t *testing.T) {
		decoded, ok, err := DecodeContentEncoding(deflated(t, page), "deflate", 0)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, page, string(decoded))
	})

	t.Run("nothing to decode", func(t *testing.T) {
		for _, encoding := range []string{"", "identity", "compress", "gzip, br"} {
			decoded, ok, err := DecodeContentEncoding([]byte(page), encoding, 0)
			require.NoError(t, err, "encoding %q", encoding)
			require.False(t, ok, "encoding %q", encoding)
			require.Equal(t, page, string(decoded), "encoding %q", encoding)
		}
	})

	t.Run("empty body", func(t *testing.T) {
		_, ok, err := DecodeContentEncoding(nil, "gzip", 0)
		require.NoError(t, err)
		require.False(t, ok)
	})

	t.Run("a body that is not gzip", func(t *testing.T) {
		decoded, ok, err := DecodeContentEncoding([]byte(page), "gzip", 0)
		require.Error(t, err, "the caller has to be able to say why the page is empty")
		require.False(t, ok)
		require.Equal(t, page, string(decoded))
	})

	t.Run("a stream cut short", func(t *testing.T) {
		cut := gzipped(t, strings.Repeat(page, 50))
		decoded, ok, err := DecodeContentEncoding(cut[:len(cut)/2], "gzip", 0)
		require.Error(t, err, "half a stream is not the page")
		require.False(t, ok)
		require.Equal(t, cut[:len(cut)/2], decoded)
	})

	t.Run("bounded by the read limit", func(t *testing.T) {
		long := strings.Repeat("a", 4096)
		decoded, ok, err := DecodeContentEncoding(gzipped(t, long), "gzip", 128)
		require.NoError(t, err)
		require.True(t, ok)
		require.Len(t, decoded, 128, "the decoded body is cut at the limit the crawl reads with")
	})

	t.Run("a whole body inside the limit is not cut", func(t *testing.T) {
		decoded, ok, err := DecodeContentEncoding(gzipped(t, page), "gzip", 4096)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, page, string(decoded))
	})

	// the decoder allocates the window a frame declares before it reads any
	// output, so the window is bounded by the decoder's own budget and not by the
	// crawl's read limit: a page streamed with a wide window is ordinary
	t.Run("a zstd window wider than the read limit", func(t *testing.T) {
		// The window a frame declares is not the body: a page streamed with an
		// 8 MiB window is read like any other and cut at the read limit, so it
		// is decoded here rather than rejected. A frame past the decoder's own
		// window budget is still refused; see TestZstdFrameBeyondTheWindowBudgetIsRejected.
		wide := zstded(t, strings.Repeat("a", 8<<20), zstd.WithWindowSize(8<<20))
		decoded, ok, err := DecodeContentEncoding(wide, "zstd", 1024)
		require.NoError(t, err)
		require.True(t, ok)
		require.Len(t, decoded, 1024)
	})
}

// A raw deflate stream can begin with bytes that are also a valid zlib header: a
// stored block starting 0x08 0x1d passes the wrapper's header check and fails on
// the read. The raw stream is what the server sent, so it is decoded.
func TestDecodeContentEncodingRetriesRawDeflateWhenTheZlibReadFails(t *testing.T) {
	// a stored block carries its length, and its low byte makes the second header
	// byte 0x1d, so the two together are a valid zlib header
	payload := []byte("12345678901234567890123456789")
	n := uint16(len(payload))
	body := []byte{0x08, byte(n), byte(n >> 8), byte(^n), byte(^n >> 8)}
	body = append(body, payload...)
	// a final empty stored block ends the stream
	body = append(body, 0x01, 0x00, 0x00, 0xff, 0xff)

	decoded, ok, err := DecodeContentEncoding(body, "deflate", 0)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, string(payload), string(decoded))
}
