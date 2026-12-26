package classify

import (
	"net/url"
	"strings"

	"github.com/projectdiscovery/katana/pkg/similarity"
)

// shingleWidth is how many tokens one feature of the fingerprint covers. Four
// tokens are long enough that two pages built from different templates do not
// share many features, and short enough that a template stays recognisable
// when a line of it changes.
const shingleWidth = 4

// fingerprint reduces a body to a simhash over the shingles of its text with
// the request taken out, and returns how many tokens it was built from. Taking
// the request out is what lets a template that echoes the path it was asked for
// ("Nothing here: /a" against "Nothing here: /b") reduce to one fingerprint.
func fingerprint(requestURL, body string) (uint64, int) {
	tokens := strings.Fields(templateText(requestURL, visibleText(body)))
	if len(tokens) == 0 {
		return 0, 0
	}
	features := make([]string, 0, len(tokens))
	if len(tokens) < shingleWidth {
		features = append(features, strings.Join(tokens, " "))
		return similarity.SimHash64(features), len(tokens)
	}
	for i := 0; i+shingleWidth <= len(tokens); i++ {
		features = append(features, strings.Join(tokens[i:i+shingleWidth], " "))
	}
	return similarity.SimHash64(features), len(tokens)
}

// tokenPunctuation is what a token may carry around a path it echoes.
const tokenPunctuation = ".,;:!?\"'()[]{}<>`"

// minInlineRequest is the shortest spelling of the request that is taken out
// wherever it appears rather than only as a whole token.
const minInlineRequest = 4

// templateText is the body as a template: lower cased, with the URL that was
// requested taken out wherever the document repeats it, and with runs of
// whitespace collapsed so indentation does not change the fingerprint.
func templateText(requestURL, body string) string {
	text := strings.ToLower(body)
	short := make(map[string]struct{})
	for _, needle := range requestForms(requestURL) {
		if needle == "" {
			continue
		}
		needle = strings.ToLower(needle)
		// a long spelling is taken out wherever it appears, which is how a path
		// echoed inside an attribute or a sentence goes; a short one, such as a
		// one-letter path, is a substring of half the document, so it is taken
		// out only as a token of its own
		if len(needle) >= minInlineRequest {
			text = strings.ReplaceAll(text, needle, " ")
			continue
		}
		short[needle] = struct{}{}
	}
	if len(short) > 0 {
		fields := strings.Fields(text)
		for i, field := range fields {
			// a path echoed inside a sentence carries the punctuation around
			// it, which is not part of the path
			if _, ok := short[strings.Trim(field, tokenPunctuation)]; ok {
				fields[i] = ""
			}
		}
		text = strings.Join(fields, " ")
	}
	return collapseSpaces(text)
}

// requestForms are the spellings of the requested URL a document may carry: the
// URL as it was requested, its path, its path with the query, and each of those
// percent-encoded, which is what an error page puts in a link.
func requestForms(requestURL string) []string {
	parsed, err := url.Parse(requestURL)
	if err != nil || parsed.Path == "" {
		return []string{requestURL}
	}
	forms := []string{
		requestURL,
		parsed.Path,
		parsed.RequestURI(),
		parsed.EscapedPath(),
		// an error page that echoes the request puts it in a link, where the
		// path is percent-encoded whether or not the request carried a query
		url.QueryEscape(parsed.Path),
		url.QueryEscape(parsed.RequestURI()),
	}
	if parsed.RawQuery != "" {
		forms = append(forms, "?"+parsed.RawQuery)
	}
	return forms
}

// collapseSpaces replaces every run of whitespace with a single space.
func collapseSpaces(text string) string {
	var builder strings.Builder
	builder.Grow(len(text))
	space := false
	for _, r := range text {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			if !space {
				builder.WriteByte(' ')
				space = true
			}
			continue
		}
		space = false
		builder.WriteRune(r)
	}
	return builder.String()
}

// hammingDistance is the number of bits two fingerprints differ in.
func hammingDistance(a, b uint64) int {
	return similarity.HammingDistance(a, b)
}

// hiddenElements are the elements whose text is not on the page.
var hiddenElements = []string{"head", "script", "style", "noscript", "template", "svg"}

// visibleText is the text a reader sees: no hidden elements and no tags. A
// fingerprint taken over the markup was decided by the head and the navigation
// a site puts on every page, so a real page matched the host's error template
// whenever that boilerplate filled the window.
func visibleText(body string) string {
	text := body
	for _, tag := range hiddenElements {
		text = stripElement(text, tag)
	}
	return stripTags(text)
}

// stripElement removes every occurrence of an element and its content.
func stripElement(body, tag string) string {
	var builder strings.Builder
	lower := lowerASCII(body)
	offset, search := 0, 0
	for {
		open := indexElement(lower, "<"+tag, search)
		if open < 0 {
			break
		}
		// the element may be self-closing or carry attributes
		start := strings.IndexByte(lower[open:], '>')
		if start < 0 {
			break
		}
		start += open + 1
		closeTag := "</" + tag
		end := indexElement(lower, closeTag, start)
		if end < 0 {
			break
		}
		builder.WriteString(body[offset:open])
		offset = end + len(closeTag)
		if gt := strings.IndexByte(lower[offset:], '>'); gt >= 0 {
			offset += gt + 1
		}
		search = offset
	}
	if offset == 0 {
		return body
	}
	builder.WriteString(body[offset:])
	return builder.String()
}

// indexElement returns the offset of prefix in text at or after from where the
// element name ends right after the prefix: "<head" is not "<header".
func indexElement(text, prefix string, from int) int {
	for {
		at := strings.Index(text[from:], prefix)
		if at < 0 {
			return -1
		}
		at += from
		after := at + len(prefix)
		if after >= len(text) || isTagNameEnd(text[after]) {
			return at
		}
		from = after
	}
}

// isTagNameEnd reports whether b ends an element name: an attribute or the end
// of the tag itself.
func isTagNameEnd(b byte) bool {
	switch b {
	case '>', '/', ' ', '\t', '\n', '\r', '\f':
		return true
	}
	return false
}

// lowerASCII folds the ASCII letters of s to lower case and leaves every other
// byte alone, so an offset found in the result is an offset in s.
//
// strings.ToLower cannot be used for that: a character whose lower case takes
// more bytes (Ⱥ becomes ⱥ) makes the folded string longer, and slicing s at an
// offset past its end panics on the page that carries it.
func lowerASCII(s string) string {
	lower := []byte(s)
	for i, char := range lower {
		if char >= 'A' && char <= 'Z' {
			lower[i] = char + ('a' - 'A')
		}
	}
	return string(lower)
}

// stripTags removes every tag, leaving the text between them.
func stripTags(body string) string {
	var builder strings.Builder
	builder.Grow(len(body))
	inTag := false
	for _, r := range body {
		switch {
		case r == '<':
			inTag = true
			builder.WriteByte(' ')
		case r == '>' && inTag:
			inTag = false
		case !inTag:
			builder.WriteRune(r)
		}
	}
	return builder.String()
}
