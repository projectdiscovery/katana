package utils

import (
	"mime"
	"strings"
	"unicode/utf8"
)

// TrimToRuneBoundary returns s cut to at most limit bytes without splitting a
// UTF-8 character. A byte cap that lands inside one leaves half a character,
// and a JSON writer replaces it, so the last character of a capped body changes.
func TrimToRuneBoundary(s string, limit int) string {
	if limit >= len(s) {
		return s
	}
	if limit < 0 {
		return ""
	}
	// A character is at most utf8.UTFMax bytes, so its start is at most
	// utf8.UTFMax-1 bytes back. Past that the bytes are not a torn UTF-8
	// character but another charset, and the limit is left where it was.
	for back := 0; back < utf8.UTFMax && limit-back >= 0; back++ {
		at := limit - back
		if !utf8.RuneStart(s[at]) {
			continue
		}
		// Only a character that runs past the limit is torn. A rune start whose
		// character ends at or before the limit means the byte at the limit
		// belongs to no character, so the limit stays where it fell and the
		// text before it is kept.
		if _, size := utf8.DecodeRuneInString(s[at:]); at+size > limit {
			// A character is only torn when the text before it is UTF-8: an
			// invalid byte earlier in the cap means the bytes here are not a
			// character at all, and the byte cap the base kept stands.
			if !utf8.ValidString(s[:at]) {
				return s[:limit]
			}
			return s[:at]
		}
		return s[:limit]
	}
	return s[:limit]
}

// TrimIncompleteRune drops the bytes of a character the end of s cuts in half.
// A body read with a byte limit ends wherever the limit falls, which can be
// inside a multi-byte character. Only a torn tail of a body that is otherwise
// UTF-8 is touched: a body that is invalid anywhere else, such as one in
// another charset, is returned unchanged.
func TrimIncompleteRune(s string) string {
	drop, torn := tornRuneTail(s)
	if !torn || !utf8.ValidString(s[:len(s)-drop]) {
		return s
	}
	return s[:len(s)-drop]
}

// declaredBodyCharset returns the charset a body declares for itself, in its
// byte order mark, its Content-Type header or a meta element, and "" when it
// declares none or declares UTF-8.
//
// A charset the reader would only fall back to is not a declaration. A body cut
// inside a character is invalid UTF-8, and the reader falls back to
// windows-1252 for it; treating that fallback as the page's own charset would
// keep the torn byte of an unlabelled UTF-8 page.
func declaredBodyCharset(content, contentType string) string {
	if content == "" || !IsTextualBody(content, contentType) {
		return ""
	}
	if _, name, certain := determineEncoding(content, contentType); certain {
		if strings.EqualFold(name, "utf-8") {
			return ""
		}
		return name
	}
	if label, ok := metaCharsetLabel(content); ok && !strings.EqualFold(label, "utf-8") {
		return label
	}
	return ""
}

// bodyIsText reports whether a response body is text. A declared media type
// decides it, so a binary type means the cut is not between characters and the
// bytes the cap kept are left as the read produced them. A response that
// declares no type is sniffed, the way the charset prescan reads it.
func bodyIsText(content, contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType == "" {
		return IsTextualBody(content, contentType)
	}
	return IsTextualMediaType(mediaType)
}

// tornUTF8Prefix returns s without its torn UTF-8 tail when the bytes before
// the tail are valid UTF-8 and already hold a non-ASCII character. A page
// served with a legacy label can still be UTF-8, and its torn tail is then
// half a character, not a whole one in the declared charset.
func tornUTF8Prefix(s string) (string, bool) {
	drop, torn := tornRuneTail(s)
	if !torn {
		return s, false
	}
	prefix := s[:len(s)-drop]
	if !hasNonASCIIByte(prefix) || !utf8.ValidString(prefix) {
		return s, false
	}
	return prefix, true
}

// TrimCappedBody drops a character a byte cap cut in half from a body read to
// a byte limit. A body that declares another charset is left as it is: a lone
// high byte at the end is a whole character there (latin-1's "caf\xe9"), and
// dropping it would lose the last character of the page. A page whose bytes
// before the torn tail are already valid UTF-8 is still cut as UTF-8. A body
// that is not text is left as it is too: the cut is not between characters
// there, so the bytes the cap kept are the ones the read produced.
func TrimCappedBody(body []byte, contentType string) []byte {
	content := string(body)
	if content == "" || !bodyIsText(content, contentType) {
		return body
	}
	if declaredBodyCharset(content, contentType) != "" {
		prefix, ok := tornUTF8Prefix(content)
		if !ok {
			return body
		}
		return []byte(prefix)
	}
	return []byte(TrimIncompleteRune(content))
}

// TrimCappedBodyToLimit returns s cut to at most limit bytes. A body that
// declares another charset is cut at the limit as it is, because a byte there
// is a character, unless the bytes before the cut are valid UTF-8 with a torn
// tail. A body that is not text is cut the same way, since the cut is not
// between characters. A UTF-8 body is cut without splitting one.
func TrimCappedBodyToLimit(s string, limit int, contentType string) string {
	if limit >= len(s) {
		return s
	}
	if limit < 0 {
		return ""
	}
	if !bodyIsText(s, contentType) {
		return s[:limit]
	}
	if declaredBodyCharset(s, contentType) != "" {
		prefix, ok := tornUTF8Prefix(s[:limit])
		if !ok {
			return s[:limit]
		}
		return prefix
	}
	return TrimToRuneBoundary(s, limit)
}

// tornRuneTail reports how many bytes at the end of s belong to a UTF-8
// character the cut left incomplete. It is the one place that tail is read:
// TrimIncompleteRune writes a body out with it, and trimPartialRune in
// charset.go decides how to read a body with it.
func tornRuneTail(s string) (drop int, torn bool) {
	n := len(s)
	if n == 0 || s[n-1] < utf8.RuneSelf {
		return 0, false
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
		return 0, false
	}
	tail := s[i:]
	if len(tail) >= expected {
		return 0, false
	}
	if len(tail) >= 2 {
		switch lead {
		case 0xE0:
			if tail[1] < 0xA0 {
				return 0, false
			}
		case 0xED:
			if tail[1] > 0x9F {
				return 0, false
			}
		case 0xF0:
			if tail[1] < 0x90 {
				return 0, false
			}
		case 0xF4:
			if tail[1] > 0x8F {
				return 0, false
			}
		}
	}
	return len(tail), true
}
