package utils

import (
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html/charset"
	"golang.org/x/text/encoding"
)

// IsTextualMediaType reports whether a parsed MIME type is text a crawler can
// read as characters. Anything else is binary as far as the crawler is
// concerned.
//
// Suffixes "+xml" / "+json" cover types such as image/svg+xml deliberately: an
// SVG is XML text carrying href/xlink:href and possibly a <script>, so it is a
// real source of references despite the image/ prefix.
func IsTextualMediaType(mediaType string) bool {
	mediaType = strings.ToLower(mediaType)
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	switch mediaType {
	case "application/javascript", "application/x-javascript", "application/ecmascript",
		"application/json", "application/xml", "application/xhtml+xml":
		return true
	}
	return strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml")
}

// sniffLen is the prefix http.DetectContentType examines; anything beyond it is
// ignored by the algorithm, so there is no reason to copy more.
const sniffLen = 512

// IsTextualBody reports whether a response body is text rather than a binary
// format.
//
// The declared Content-Type decides it when there is one. When the server sent
// NONE -- or the generic application/octet-stream, which means the same thing
// in practice -- the body is sniffed rather than skipped: an untyped response
// is common on embedded servers and appliance interfaces, and refusing to read
// those would trade one silent coverage gap for another. http.DetectContentType
// identifies binary formats from their magic bytes, which is what this gate
// actually needs to exclude.
func IsTextualBody(content, contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType == "" || strings.EqualFold(mediaType, "application/octet-stream") {
		if content == "" {
			return false
		}
		head := content
		if len(head) > sniffLen {
			head = head[:sniffLen]
		}
		mediaType, _, err = mime.ParseMediaType(http.DetectContentType([]byte(head)))
		if err != nil {
			return false
		}
	}
	return IsTextualMediaType(mediaType)
}

// encodingSniffLen is how much of a body the charset prescan reads for a
// <meta charset> declaration, the same prefix the HTML specification scans.
const encodingSniffLen = 1024

// DecodeTextBody returns the text of a textual response body as UTF-8.
//
// A reference in a page is written in the charset of the page: on a GBK or
// Shift_JIS page a link to /中文 is those characters as GBK bytes, and reading
// the bytes as UTF-8 turns them into a different, wrong URL that the server
// answers with 404. The charset comes from the Content-Type header, from a BOM,
// or from a <meta charset> declaration in the head, in that order.
//
// A body whose bytes are already valid UTF-8 is returned as it is, whatever a
// header claims: a UTF-8 page served with a latin-1 label keeps its text, which
// is what makes the check safe to apply to every page. UTF-16 is the exception,
// because its bytes are valid UTF-8 (every other byte is NUL) and only the BOM
// or the declared encoding says so.
//
// A body that is not textual is returned untouched: a binary body has no text
// to decode, and rewriting it would break the magic bytes a later content-type
// sniff reads.
func DecodeTextBody(content, contentType string) string {
	if content == "" || !IsTextualBody(content, contentType) {
		return content
	}
	text := content
	if needsCharsetDecoding(content, contentType) {
		// charset.NewReader decodes the declared encoding and replaces a byte
		// it cannot decode instead of failing the whole body.
		if reader, err := charset.NewReader(strings.NewReader(content), contentType); err == nil {
			if decoded, err := io.ReadAll(reader); err == nil {
				text = string(decoded)
			}
		}
	}
	// A byte order mark is not part of the text, whatever the encoding: a
	// browser drops it before the first tag is read.
	return strings.TrimPrefix(text, "\ufeff")
}

// TextBodyCharset returns the name of the charset DecodeTextBody reads a
// textual body in, and "" when the body is read as UTF-8 as it is.
//
// A page's references are written in the charset of the page, and the query of
// a reference is encoded in that charset too, so the caller that resolves
// references needs the same answer the decoder used rather than a second
// reading of the same bytes.
func TextBodyCharset(content, contentType string) string {
	if content == "" || !IsTextualBody(content, contentType) {
		return ""
	}
	name, needs, declared := charsetDecoding(content, contentType)
	if needs {
		return name
	}
	// A body that is all ASCII is valid text in every charset, so the declared
	// charset still decides how a reference in it is written: a page of plain
	// ASCII can hold an entity such as &#20013;, and the character it decodes
	// to has to go back out in the charset of the page. A body that holds
	// non-ASCII bytes and is valid UTF-8 is UTF-8 text whatever its label says,
	// and is left alone.
	if hasNonASCIIByte(content) {
		return ""
	}
	if declared && !strings.EqualFold(name, "utf-8") {
		return name
	}
	// DetermineEncoding reports a meta declaration as uncertain, so a page that
	// names its charset in a meta tag is read here instead: a declaration is
	// what a browser goes by, whether it came in the header or in the head.
	if label, ok := declaredCharsetLabel(content); ok {
		return label
	}
	return ""
}

// declaredCharsetLabel returns the charset label a page names for itself in a
// meta declaration, and whether it named one this build can encode.
func declaredCharsetLabel(content string) (string, bool) {
	head := content
	if len(head) > encodingSniffLen {
		head = head[:encodingSniffLen]
	}
	lower := strings.ToLower(head)
	for {
		i := strings.Index(lower, "charset")
		if i < 0 {
			return "", false
		}
		lower = lower[i+len("charset"):]
		rest := strings.TrimLeftFunc(lower, unicode.IsSpace)
		if !strings.HasPrefix(rest, "=") {
			continue
		}
		label := strings.TrimLeftFunc(rest[1:], unicode.IsSpace)
		label = strings.Trim(label, `"'`)
		if end := strings.IndexFunc(label, endsCharsetLabel); end >= 0 {
			label = label[:end]
		}
		if label == "" {
			continue
		}
		if enc, _ := charset.Lookup(label); enc == nil {
			continue
		}
		if strings.EqualFold(label, "utf-8") {
			return "", false
		}
		return label, true
	}
}

// endsCharsetLabel reports whether r cannot be part of a charset label.
func endsCharsetLabel(r rune) bool {
	switch r {
	case ';', '>', '/', '"', 0x27:
		return true
	}
	return unicode.IsSpace(r)
}

// hasNonASCIIByte reports whether content holds a byte outside ASCII.
func hasNonASCIIByte(content string) bool {
	for i := 0; i < len(content); i++ {
		if content[i] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// needsCharsetDecoding reports whether content is not already UTF-8 text.
func needsCharsetDecoding(content, contentType string) bool {
	_, needs, _ := charsetDecoding(content, contentType)
	return needs
}

// charsetDecoding names the charset content is read in, whether reading it as
// UTF-8 would be wrong, and whether the page declared that charset rather than
// falling back to the default of the specification.
func charsetDecoding(content, contentType string) (string, bool, bool) {
	head := content
	if len(head) > encodingSniffLen {
		head = head[:encodingSniffLen]
	}
	enc, name, certain := charset.DetermineEncoding([]byte(head), contentType)
	if enc == encoding.Nop || strings.EqualFold(name, "utf-8") {
		return name, false, certain
	}
	// A stateful encoding such as ISO-2022-JP writes its non-ASCII text between
	// escape sequences, so a body of it can be all ASCII and still not be the
	// text the page means: 世界 is ESC $ B @ $ 3 & ESC ( B. An escape byte
	// therefore rules out the shortcut, whatever the rest of the bytes look
	// like.
	if strings.ContainsRune(content, 0x1b) {
		return name, true, certain
	}
	if !strings.HasPrefix(strings.ToLower(name), "utf-16") && utf8.ValidString(content) {
		return name, false, certain
	}
	return name, true, certain
}
