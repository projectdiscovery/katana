package utils

import (
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/html"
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
	if enc, _, needs, _ := charsetDecoding(content, contentType); needs && enc != nil {
		// Decode with the resolved encoding (using the same head-only prescan
		// policy as charsetDecoding); invalid bytes are replaced with U+FFFD.
		if decoded, err := io.ReadAll(enc.NewDecoder().Reader(strings.NewReader(content))); err == nil {
			text = string(decoded)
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
	_, name, needs, declared := charsetDecoding(content, contentType)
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
	if declared {
		// A charset the header named, or a byte order mark, is the declaration
		// a browser goes by, and a page cannot override it from its own markup:
		// a UTF-8 header keeps UTF-8 even when the page carries a meta tag that
		// says otherwise.
		if strings.EqualFold(name, "utf-8") {
			return ""
		}
		return name
	}
	// Nothing in the bytes or the header named a charset, so a meta element in
	// the head is the declaration: a declaration is what a browser goes by
	// whether it came in the header or in the markup.
	if label, ok := metaCharsetLabel(content); ok && !strings.EqualFold(label, "utf-8") {
		return label
	}
	return ""
}

// metaCharsetLabel returns the charset label a page declares for itself in a
// <meta> element in its head, and whether it named one this build can encode.
//
// Only a meta element counts. Text that looks like a declaration but is not one
// -- a charset= in a script body, in a link's href, in a comment, or in a meta
// tag in the body -- is not a declaration a browser would use, and reading one
// as a declaration sends the page's references out in a charset the page never
// named. The scan therefore reads tags, not text: it covers the same 1024 bytes
// the HTML specification scans and stops at the first body element.
func metaCharsetLabel(content string) (string, bool) {
	head := content
	if len(head) > encodingSniffLen {
		head = head[:encodingSniffLen]
	}
	tokenizer := html.NewTokenizer(strings.NewReader(head))
	for {
		switch tokenizer.Next() {
		case html.ErrorToken:
			return "", false
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := tokenizer.TagName()
			switch strings.ToLower(string(name)) {
			case "body":
				return "", false
			case "meta":
				if label, ok := metaCharsetAttribute(tokenizer, hasAttr); ok {
					return label, true
				}
			}
		}
	}
}

// metaCharsetAttribute returns the charset a meta element declares, in either
// form: a charset attribute, or a content attribute on a content-type
// http-equiv. Attribute order and quoting are the tokenizer's business, so
// <meta charset=gbk>, <meta charset='gbk'> and a content attribute written
// before its http-equiv all read the same.
func metaCharsetAttribute(tokenizer *html.Tokenizer, hasAttr bool) (string, bool) {
	var charsetAttr, httpEquiv, contentAttr string
	for hasAttr {
		var key, value []byte
		key, value, hasAttr = tokenizer.TagAttr()
		switch strings.ToLower(string(key)) {
		case "charset":
			charsetAttr = string(value)
		case "http-equiv":
			httpEquiv = string(value)
		case "content":
			contentAttr = string(value)
		}
	}
	if label, ok := usableCharsetLabel(charsetAttr); ok {
		return label, true
	}
	if strings.EqualFold(strings.TrimSpace(httpEquiv), "content-type") {
		if label, ok := usableCharsetLabel(contentCharsetLabel(contentAttr)); ok {
			return label, true
		}
	}
	return "", false
}

// contentCharsetLabel returns the charset a meta content attribute names, as in
// content="text/html; charset=gbk".
func contentCharsetLabel(content string) string {
	if _, params, err := mime.ParseMediaType(content); err == nil {
		return params["charset"]
	}
	// A content attribute a browser accepts but mime.ParseMediaType refuses,
	// such as one written with single quotes, still names its charset after
	// charset=.
	lower := strings.ToLower(content)
	i := strings.Index(lower, "charset")
	if i < 0 {
		return ""
	}
	rest := strings.TrimLeftFunc(lower[i+len("charset"):], unicode.IsSpace)
	if !strings.HasPrefix(rest, "=") {
		return ""
	}
	label := strings.TrimLeftFunc(rest[1:], unicode.IsSpace)
	label = strings.Trim(label, `"'`)
	if end := strings.IndexFunc(label, endsCharsetLabel); end >= 0 {
		label = label[:end]
	}
	return label
}

// usableCharsetLabel trims a label and reports whether it names a known
// charset, returning its canonical name (including "utf-8" so callers stop
// scanning at the first valid declaration).
func usableCharsetLabel(label string) (string, bool) {
	label = strings.TrimSpace(strings.Trim(label, `"'`))
	if label == "" {
		return "", false
	}
	enc, canonical := charset.Lookup(label)
	if enc == nil {
		return "", false
	}
	return canonical, true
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

// determineEncoding resolves the encoding of content using BOM, Content-Type
// header, head-only <meta> prescan, and finally the windows-1252 default.
func determineEncoding(content, contentType string) (encoding.Encoding, string, bool) {
	bom := content
	if len(bom) > 3 {
		bom = bom[:3]
	}
	enc, name, certain := charset.DetermineEncoding([]byte(bom), contentType)
	if certain {
		return enc, name, true
	}
	if label, ok := metaCharsetLabel(content); ok {
		if metaEnc, canonical := charset.Lookup(label); metaEnc != nil {
			return metaEnc, canonical, false
		}
	}
	return enc, name, false
}

// charsetDecoding names the charset content is read in, whether reading it as
// UTF-8 would be wrong, and whether the page declared that charset rather than
// falling back to the default of the specification.
func charsetDecoding(content, contentType string) (encoding.Encoding, string, bool, bool) {
	enc, name, certain := determineEncoding(content, contentType)
	if enc == encoding.Nop || strings.EqualFold(name, "utf-8") {
		return enc, name, false, certain
	}
	// A stateful encoding such as ISO-2022-JP writes its non-ASCII text between
	// escape sequences, so a body of it can be all ASCII and still not be the
	// text the page means: 世界 is ESC $ B @ $ 3 & ESC ( B. An escape byte
	// therefore rules out the shortcut for ISO-2022-JP.
	if strings.EqualFold(name, "iso-2022-jp") && strings.ContainsRune(content, 0x1b) {
		return enc, name, true, certain
	}
	if !strings.HasPrefix(strings.ToLower(name), "utf-16") && utf8.ValidString(trimPartialRune(content)) {
		return enc, name, false, certain
	}
	return enc, name, true, certain
}

// trimPartialRune drops an incomplete UTF-8 sequence at the end of s, which is
// what -mrs leaves when it cuts a body inside a character. The body is still
// UTF-8: the label does not get to decide how to read it because the last
// character was cut in half.
func trimPartialRune(s string) string {
	n := len(s)
	if n == 0 || s[n-1] < utf8.RuneSelf {
		return s
	}
	// Walk back over at most utf8.UTFMax-1 trailing continuation bytes (0x80..0xBF)
	// to locate a candidate UTF-8 lead byte.
	i := n - 1
	for i > 0 && n-1-i < utf8.UTFMax-1 && (s[i]&0xC0) == 0x80 {
		i--
	}
	lead := s[i]
	var expected int
	switch {
	case lead >= 0xC2 && lead <= 0xDF:
		expected = 2
	case lead >= 0xE0 && lead <= 0xEF:
		expected = 3
	case lead >= 0xF0 && lead <= 0xF4:
		expected = 4
	default:
		return s
	}
	tail := s[i:]
	if len(tail) >= expected {
		return s
	}
	if len(tail) >= 2 {
		switch lead {
		case 0xE0:
			if tail[1] < 0xA0 {
				return s
			}
		case 0xED:
			if tail[1] > 0x9F {
				return s
			}
		case 0xF0:
			if tail[1] < 0x90 {
				return s
			}
		case 0xF4:
			if tail[1] > 0x8F {
				return s
			}
		}
	}
	// Only treat a trailing incomplete sequence as a truncated UTF-8 body when
	// the prefix already contains valid non-ASCII UTF-8 bytes; otherwise a
	// short single-byte-encoded string ending in a high byte (e.g. "caf\xe9")
	// would be misclassified as UTF-8.
	if !hasNonASCIIByte(s[:i]) {
		return s
	}
	return s[:i]
}
