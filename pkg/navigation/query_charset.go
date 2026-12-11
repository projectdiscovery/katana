package navigation

import (
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html/charset"
	"golang.org/x/text/encoding"
)

// EncodeQueryInCharset rewrites the query of rawURL so that its non-ASCII text
// is percent-encoded as bytes of charsetName.
//
// A path goes on the wire as UTF-8 whatever the page says, but a query does
// not: a browser reading <a href="/s?q=中文"> from a GBK page asks the server
// for /s?q=%D6%D0%CE%C4, and a backend that answers in GBK expects exactly
// those bytes. The reference was decoded to text before it was resolved, so
// the page's charset has to be put back here, where the URL is built.
//
// rawURL comes back unchanged whenever there is nothing to put back: no
// charset, UTF-8, an empty or all-ASCII query, or escapes that already hold
// bytes which are not UTF-8 text, which is a page that wrote the bytes of its
// own charset itself.
func EncodeQueryInCharset(rawURL, charsetName string) string {
	if rawURL == "" || charsetName == "" || strings.EqualFold(charsetName, "utf-8") {
		return rawURL
	}
	enc, _ := charset.Lookup(charsetName)
	if enc == nil || enc == encoding.Nop {
		return rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.RawQuery == "" {
		return rawURL
	}
	text, ok := unescapeQuery(parsed.RawQuery)
	if !ok || !utf8.ValidString(text) || isASCIIText(text) {
		return rawURL
	}
	// An encoder replaces what the charset cannot represent, which is what a
	// browser does with a character the page's charset has no code for.
	encoded, err := enc.NewEncoder().Bytes([]byte(text))
	if err != nil {
		return rawURL
	}
	parsed.RawQuery = escapeQuery(encoded)
	return parsed.String()
}

// unescapeQuery turns the %XX escapes of a query into the bytes they stand
// for, leaving everything else, '+' included, as it is. A '+' in a URL query
// is a plus, not a space; only form encoding reads it as a space.
func unescapeQuery(query string) (string, bool) {
	if !strings.ContainsRune(query, '%') {
		return query, true
	}
	var b strings.Builder
	b.Grow(len(query))
	for i := 0; i < len(query); i++ {
		if query[i] != '%' {
			b.WriteByte(query[i])
			continue
		}
		if i+2 >= len(query) {
			return "", false
		}
		hi, ok1 := unhex(query[i+1])
		lo, ok2 := unhex(query[i+2])
		if !ok1 || !ok2 {
			return "", false
		}
		b.WriteByte(hi<<4 | lo)
		i += 2
	}
	return b.String(), true
}

// escapeQuery percent-encodes the bytes a query cannot carry literally. The
// characters that separate and join query parameters stay readable, so the
// structure of the query is preserved.
func escapeQuery(query []byte) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(query))
	for _, c := range query {
		if isQueryByte(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0f])
	}
	return b.String()
}

// isQueryByte reports whether c may appear literally in a query. Everything
// else is escaped, non-ASCII bytes included: those are the ones that make the
// charset matter.
func isQueryByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	switch c {
	case '-', '.', '_', '~', '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@', '/', '?':
		return true
	}
	return false
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func isASCIIText(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}
