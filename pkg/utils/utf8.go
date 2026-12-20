package utils

import "unicode/utf8"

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
	// A character is at most utf8.UTFMax bytes, so a boundary is at most
	// utf8.UTFMax-1 bytes back. Past that the bytes are not a torn UTF-8
	// character but another charset, and the limit is left where it was.
	for back := 0; back < utf8.UTFMax-1 && limit-back > 0; back++ {
		if utf8.RuneStart(s[limit-back]) {
			return s[:limit-back]
		}
	}
	return s[:limit]
}

// TrimIncompleteRune drops the bytes of a character the end of s cuts in half.
// A body read with a byte limit ends wherever the limit falls, which can be
// inside a multi-byte character. Only a torn tail is touched: a body that is
// invalid anywhere else, such as one in another charset, is returned unchanged.
func TrimIncompleteRune(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	for dropped := 1; dropped <= utf8.UTFMax-1 && dropped <= len(s); dropped++ {
		if utf8.ValidString(s[:len(s)-dropped]) {
			return s[:len(s)-dropped]
		}
	}
	return s
}
