package common

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"math"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

// DecodeContentEncoding returns body decoded for the Content-Encoding the
// response carries, for the compressions a client leaves to its caller.
//
// Go's http transport asks for gzip itself and undoes it, but only while the
// request carries no Accept-Encoding of its own: the moment a crawl sets one,
// with -H or a header file, the transport stops decoding and hands back the
// bytes the server sent. A page read as gzip bytes parses into no links at all,
// which looks like a site with nothing on it rather than a header the crawl
// chose.
//
// ok is false when there is nothing to decode, which leaves body as it is. The
// decoded body is cut at maxBodySize, so a compressed body cannot expand past
// the size the crawl reads with; a limit of zero or less keeps it whole. err is
// set when the response declares a compression that is understood and the bytes
// are not it, so the caller can say why a page yielded nothing instead of
// leaving it looking like a page without links.
func DecodeContentEncoding(body []byte, contentEncoding string, maxBodySize int) ([]byte, bool, error) {
	encoding := strings.ToLower(strings.TrimSpace(contentEncoding))
	if encoding == "" || encoding == "identity" || len(body) == 0 {
		return body, false, nil
	}
	// a list of encodings is applied by the server in the order it is written,
	// so it is undone from the last one back; anything else is left alone
	if strings.Contains(encoding, ",") {
		return body, false, nil
	}

	var reader io.Reader
	switch encoding {
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body, false, err
		}
		defer func() { _ = gz.Close() }()
		reader = gz
	case "br":
		// a browser asks for brotli before gzip, so a crawl that copies a
		// browser's Accept-Encoding is answered with it
		reader = brotli.NewReader(bytes.NewReader(body))
	case "zstd":
		// the decoder allocates the window the frame header declares before it
		// reads any output, so a ten byte frame could ask for half a gigabyte:
		// the crawl's own read limit is the most it may ask for
		var options []zstd.DOption
		if maxBodySize > 0 {
			options = append(options, zstd.WithDecoderMaxMemory(uint64(maxBodySize)))
		}
		zr, err := zstd.NewReader(bytes.NewReader(body), options...)
		if err != nil {
			return body, false, err
		}
		defer zr.Close()
		reader = zr
	case "deflate":
		// deflate is the zlib wrapper in the standard, and a raw deflate stream
		// on servers that write it without one
		if zr, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			defer func() { _ = zr.Close() }()
			reader = zr
		} else {
			reader = flate.NewReader(bytes.NewReader(body))
		}
	default:
		return body, false, nil
	}

	if maxBodySize > 0 {
		// one byte past the limit tells a body that ends inside it from one the
		// limit cut, without reading the whole of a body that would expand
		limit := int64(maxBodySize)
		if maxBodySize < math.MaxInt {
			limit++
		}
		reader = io.LimitReader(reader, limit)
	}
	decoded, err := io.ReadAll(reader)
	if err != nil {
		// a stream cut short is not the page: the caller keeps what it read off
		// the wire rather than a partial decode
		return body, false, err
	}
	if maxBodySize > 0 && len(decoded) > maxBodySize {
		// The body is longer than the crawl reads, so it is cut here exactly as
		// the wire read cuts an uncompressed body at the same limit. The rest is
		// not drained to prove the stream was whole: that drain is the
		// decompression work the limit exists to bound, and a body past -mrs is
		// a page cut at -mrs, not a failed stream. A stream that ends inside the
		// limit is still read to its end, so its own error surfaces.
		decoded = decoded[:maxBodySize]
	}
	return decoded, true, nil
}
