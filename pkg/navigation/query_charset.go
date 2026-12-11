package navigation

import (
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html/charset"
	"golang.org/x/text/encoding"
)

// EncodeQueryInCharset rewrites the query of rawURL so that the characters it
// carries literally are percent-encoded as bytes of charsetName.
//
// A path goes on the wire as UTF-8 whatever the page says, but a query does
// not: a browser reading <a href="/s?q=中文"> from a GBK page asks the server
// for /s?q=%D6%D0%CE%C4, and a backend that answers in GBK expects exactly
// those bytes. The reference was decoded to text before it was resolved, so
// the page's charset has to be put back here, where the URL is built.
//
// Only characters written literally in the reference are encoded. An escape
// the page already wrote, %E4%B8%AD%E6%96%87 say, is bytes rather than text: it
// is what the author meant to send, and a browser sends it unchanged, so it is
// copied as it is.
//
// rawURL comes back unchanged whenever there is nothing to put back: no
// charset, UTF-8, an empty or all-ASCII query.
func EncodeQueryInCharset(rawURL, charsetName string) string {
	enc := lookupCharset(charsetName)
	if rawURL == "" || (enc == nil && !isUTF16Output(charsetName)) {
		return rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.RawQuery == "" {
		return rawURL
	}
	encoded := encodeQueryText(parsed.RawQuery, enc)
	if encoded == parsed.RawQuery {
		return rawURL
	}
	parsed.RawQuery = encoded
	return parsed.String()
}

// EncodeQueryAsUTF8 rewrites the query of rawURL so that the characters it
// carries literally are percent-encoded as UTF-8, whatever charset the page
// was served in.
//
// This is the rule for a URL a script builds: a script's strings are UTF-8 in
// the browser whatever the charset of the document that loaded it, so
// fetch("/api/search.php?q=é") on a windows-1252 page asks for q=%C3%A9 and
// not q=%E9. Escapes the script already wrote are bytes rather than text, so
// they are copied as they are, exactly as EncodeQueryInCharset copies them.
func EncodeQueryAsUTF8(rawURL string) string {
	if rawURL == "" {
		return rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.RawQuery == "" {
		return rawURL
	}
	encoded := encodeQueryText(parsed.RawQuery, nil)
	if encoded == parsed.RawQuery {
		return rawURL
	}
	parsed.RawQuery = encoded
	return parsed.String()
}

// TextInCharset returns text as the bytes of charsetName.
//
// A form submission is written in the charset of the page that made it, both
// in the query of a GET and in the body of a POST, so the values have to be
// converted before the submission encodes them. A character the charset cannot
// represent comes back as the numeric reference the encoder writes for it,
// which the submission then escapes like any other character.
//
// text comes back unchanged when there is no charset to convert to.
func TextInCharset(text, charsetName string) string {
	enc := lookupCharset(charsetName)
	if text == "" || enc == nil {
		// A UTF-16 page writes UTF-8, and the text is UTF-8 already.
		return text
	}
	encoded, err := enc.NewEncoder().String(text)
	if err != nil {
		return text
	}
	return encoded
}

// isUTF16Output reports whether a page charset means "write UTF-8": the URL
// standard and the form submission algorithm both map UTF-16BE and UTF-16LE to
// UTF-8 before a URL or a data set is written, because those bytes carry NULs
// and a byte order. The body is still decoded from UTF-16.
func isUTF16Output(charsetName string) bool {
	name := strings.ToLower(strings.TrimSpace(charsetName))
	if name == "" {
		return false
	}
	_, canonical := charset.Lookup(name)
	return canonical == "utf-16le" || canonical == "utf-16be"
}

// KnownCharset reports whether label names a charset this build can encode to,
// and returns the label to use for it. A label this build does not know is not
// a submission encoding, so the caller keeps the charset of the page.
func KnownCharset(label string) (string, bool) {
	name := strings.ToLower(strings.TrimSpace(label))
	if name == "" {
		return "", false
	}
	if strings.EqualFold(name, "utf-8") {
		return "utf-8", true
	}
	if _, canonical := charset.Lookup(name); canonical == "" {
		return "", false
	}
	return name, true
}

// lookupCharset resolves a charset name to the encoding that reads it, and
// returns nil when there is nothing to encode: an empty name, UTF-8, or a name
// this build does not know.
func lookupCharset(charsetName string) encoding.Encoding {
	name := strings.ToLower(strings.TrimSpace(charsetName))
	if name == "" || strings.EqualFold(name, "utf-8") {
		return nil
	}
	enc, canonical := charset.Lookup(name)
	// UTF-16 is an input encoding only: the URL standard and the form
	// submission algorithm both map it to UTF-8 before a URL or a data set is
	// written, because its bytes carry NULs and a byte order.
	if enc == nil || enc == encoding.Nop || canonical == "utf-8" ||
		canonical == "utf-16le" || canonical == "utf-16be" {
		return nil
	}
	return enc
}

// encodeQueryText percent-encodes the characters a query carries literally in
// the bytes of enc. Escapes the page wrote and ASCII stay as they are: an
// escape is already the bytes the server should receive, and the ASCII is the
// structure of the query, its separators included.
func encodeQueryText(query string, enc encoding.Encoding) string {
	if isASCIIText(query) {
		return query
	}
	var encoder *encoding.Encoder
	if enc != nil {
		encoder = enc.NewEncoder()
	}
	var b strings.Builder
	b.Grow(len(query))
	for i := 0; i < len(query); {
		if c := query[i]; c == '%' && i+2 < len(query) && isHexDigit(query[i+1]) && isHexDigit(query[i+2]) {
			b.WriteString(query[i : i+3])
			i += 3
			continue
		}
		if query[i] < utf8.RuneSelf {
			b.WriteByte(query[i])
			i++
			continue
		}
		// A run of literal non-ASCII text: the bytes of the page's charset for
		// it, each one escaped. Every byte is escaped because the encoder
		// answers a character the charset has no code for with a numeric
		// reference such as &#20013;, whose & and ; would otherwise split the
		// query into another parameter.
		end := i
		for end < len(query) && query[end] >= utf8.RuneSelf {
			end++
		}
		run := query[i:end]
		if !utf8.ValidString(run) {
			b.WriteString(run)
			i = end
			continue
		}
		encoded := []byte(run)
		if encoder != nil {
			var err error
			if encoded, err = encoder.Bytes([]byte(run)); err != nil {
				b.WriteString(run)
				i = end
				continue
			}
		}
		for _, c := range encoded {
			// Unreserved ASCII stays readable; everything else, the & and ;
			// of a numeric reference included, is escaped.
			if isUnreservedByte(c) {
				b.WriteByte(c)
				continue
			}
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
		i = end
	}
	return b.String()
}

const hexDigits = "0123456789ABCDEF"

// isUnreservedByte reports whether c is one of the unreserved characters of
// RFC 3986, which need no escaping anywhere in a URL.
func isUnreservedByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	switch c {
	case '-', '.', '_', '~':
		return true
	}
	return false
}

func isHexDigit(c byte) bool {
	switch {
	case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		return true
	}
	return false
}

func isASCIIText(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// EncodeFormBodyInCharset rewrites a form-urlencoded data set so that every
// name and value in it is the bytes of charsetName.
//
// A form is submitted in the charset of the page that carries it, so a field
// written as GBK bytes on a GBK page has to be submitted as those bytes even
// though it was decoded to text to be read. The data set is already escaped by
// the time it gets here, so each value is unescaped, encoded, and escaped
// again; a value whose escapes are not UTF-8 text is left as it is.
func EncodeFormBodyInCharset(body, charsetName string) string {
	enc := lookupCharset(charsetName)
	if body == "" || (enc == nil && !isUTF16Output(charsetName)) {
		return body
	}
	return encodeFormPairs(body, enc)
}

// EncodeFormURLInCharset is EncodeFormBodyInCharset for the query of rawURL,
// which is where a GET submission carries its data set.
func EncodeFormURLInCharset(rawURL, charsetName string) string {
	enc := lookupCharset(charsetName)
	if rawURL == "" || (enc == nil && !isUTF16Output(charsetName)) {
		return rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.RawQuery == "" {
		return rawURL
	}
	parsed.RawQuery = encodeFormPairs(parsed.RawQuery, enc)
	return parsed.String()
}

func encodeFormPairs(query string, enc encoding.Encoding) string {
	parts := strings.Split(query, "&")
	for i, part := range parts {
		if part == "" {
			continue
		}
		name, value, hasValue := strings.Cut(part, "=")
		name = encodeFormValue(name, enc)
		if hasValue {
			parts[i] = name + "=" + encodeFormValue(value, enc)
			continue
		}
		parts[i] = name
	}
	return strings.Join(parts, "&")
}

// encodeFormValue unescapes one name or value of a form data set, encodes it
// in enc, and escapes it again the way a form submission does.
func encodeFormValue(value string, enc encoding.Encoding) string {
	if value == "" {
		return value
	}
	text, err := url.QueryUnescape(value)
	if err != nil || !utf8.ValidString(text) {
		return value
	}
	encoded := text
	if enc != nil {
		var err error
		if encoded, err = enc.NewEncoder().String(text); err != nil {
			return value
		}
	}
	var b strings.Builder
	b.Grow(len(encoded))
	for i := 0; i < len(encoded); i++ {
		c := encoded[i]
		switch {
		case isUnreservedByte(c):
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}
