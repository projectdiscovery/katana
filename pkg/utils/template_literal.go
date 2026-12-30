package utils

import "strings"

// resolveTemplateLiterals rewrites the JavaScript template literals of data
// that hold a ${...} interpolation, so that the endpoint regex only sees text
// that is a real part of a path or query.
//
// An interpolation has a meaning only inside backticks. Outside them, in
// single or double quotes, "${" is literal text and is left alone, which
// leaves the string without a usable endpoint.
//
// In a template literal the text is cut at the first interpolation and the
// static part is kept only when it ends at a boundary the value can fill:
//
//   - in the path, the interpolation is the last segment: a prefix ending in
//     "/" that is followed by the end of the literal, "?" or "#", as in
//     `/api/users/${id}` and `/api/users/${id}?full=1`;
//   - in the query or fragment, a prefix ending in "=" or "&", as in
//     `/api/items?id=${id}` and `/api/items?a=1&${rest}`.
//
// Anything else is dropped: an interpolation in the middle of a path or of a
// segment (`/api/${v}/posts`, `/api/user${id}`) has no static endpoint, and its
// prefix would be a request the page never makes.
//
// A full URL is a request whatever surrounds it, so one written in the static
// text on either side of an interpolation is kept even when the prefix rules
// above drop the rest of that text.
func resolveTemplateLiterals(data string) string {
	if !strings.Contains(data, "${") || !strings.Contains(data, "`") {
		return data
	}
	var out strings.Builder
	for i := 0; i < len(data); {
		if data[i] != '`' {
			// comments and quoted strings are copied as they are: a backtick
			// inside them does not open a template literal
			if next := skipNonCode(data, i); next > i {
				out.WriteString(data[i:next])
				i = next
				continue
			}
			out.WriteByte(data[i])
			i++
			continue
		}
		end, static, after, exprs, hasInterpolation := scanTemplate(data, i+1)
		if end < 0 {
			// no closing backtick: this is not a template literal
			out.WriteString(data[i:])
			break
		}
		if !hasInterpolation {
			out.WriteString(data[i : end+1])
		} else {
			out.WriteByte('`')
			keptPrefix := keepTemplatePrefix(static, after)
			if keptPrefix {
				out.WriteString(static)
			}
			out.WriteByte('`')
			if !keptPrefix {
				// the static text before the interpolation is dropped, but a full
				// url in it is still a request the literal makes
				for _, url := range fullURLs(static) {
					out.WriteString("\n\"" + url + "\"\n")
				}
			}
			// a message after the interpolation keeps the links it holds. Each
			// one is quoted, because the query of a match runs over whitespace
			// and would otherwise take the next link with it
			for _, url := range fullURLs(after) {
				out.WriteString("\n\"" + url + "\"\n")
			}
			// endpoints written inside the expressions are real requests
			for _, expr := range exprs {
				out.WriteString("\n" + quotedStrings(expr) + "\n")
			}
		}
		i = end + 1
	}
	return out.String()
}

// scanTemplate scans a template literal whose content starts at from. It
// returns the index of the closing backtick, the static text before the first
// interpolation, the literal text right after that interpolation up to the
// closing backtick, the source of every interpolation expression, and whether
// there is an interpolation. The end is -1 when the literal is not closed.
func scanTemplate(data string, from int) (end int, static, after string, exprs []string, hasInterpolation bool) {
	staticEnd, afterStart := -1, -1
	for i := from; i < len(data); i++ {
		switch data[i] {
		case '\\':
			i++
		case '`':
			if staticEnd < 0 {
				return i, "", "", nil, false
			}
			return i, data[from:staticEnd], data[afterStart:i], exprs, true
		case '$':
			if i+1 < len(data) && data[i+1] == '{' {
				close := skipInterpolation(data, i+2)
				if close < 0 {
					return -1, "", "", nil, false
				}
				exprs = append(exprs, data[i+2:close])
				if staticEnd < 0 {
					staticEnd, afterStart = i, close+1
				}
				i = close
			}
		}
	}
	return -1, "", "", nil, false
}

// skipInterpolation returns the index of the "}" that closes an interpolation
// whose expression starts at from, skipping braces inside nested strings and
// template literals, or -1 when it is not closed.
func skipInterpolation(data string, from int) int {
	depth := 1
	for i := from; i < len(data); i++ {
		switch data[i] {
		case '\\':
			i++
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		case '"', '\'', '/':
			if next := skipNonCode(data, i); next > i {
				i = next - 1
			}
		case '`':
			end, _, _, _, _ := scanTemplate(data, i+1)
			if end < 0 {
				return -1
			}
			i = end
		}
	}
	return -1
}

func keepTemplatePrefix(static, after string) bool {
	if static == "" {
		return false
	}
	// a prefix such as "app/" in `app/${id}` is a word, not a request: only a
	// path from the root, a dot relative path from the document or an absolute
	// URL is one
	if !strings.HasPrefix(static, "/") && !isDotRelative(static) && !hasURLSchemePrefix(static) {
		return false
	}
	if strings.ContainsAny(static, "?#") {
		return strings.HasSuffix(static, "=") || strings.HasSuffix(static, "&")
	}
	return strings.HasSuffix(static, "/") && (after == "" || after[0] == '?' || after[0] == '#')
}

// skipNonCode returns the index after the comment or quoted string that starts
// at i, or i when none starts there. A quoted string ends on its line: an
// unclosed quote is not a string. "//" right after a URL scheme such as
// "https:" and followed by a host is part of a URL, not a comment.
func skipNonCode(data string, i int) int {
	switch data[i] {
	case '"', '\'':
		quote := data[i]
		for j := i + 1; j < len(data) && data[j] != '\n'; j++ {
			switch data[j] {
			case '\\':
				// a backslash escapes the next byte; an escaped CRLF is one
				// line continuation, so both of its bytes are consumed
				if strings.HasPrefix(data[j+1:], "\r\n") {
					j++
				}
				j++
			case quote:
				return j + 1
			}
		}
	case '/':
		if i+1 >= len(data) {
			return i
		}
		switch data[i+1] {
		case '/':
			if isURLScheme(data[:i]) && urlFollows(data, i+2) {
				return i
			}
			if nl := strings.IndexByte(data[i:], '\n'); nl >= 0 {
				return i + nl
			}
			return len(data)
		case '*':
			if end := strings.Index(data[i+2:], "*/"); end >= 0 {
				return i + 2 + end + 2
			}
			// an unclosed block comment runs to the end of the data, like an
			// unclosed line comment above. Returning i instead would hand the
			// bytes back one at a time, and every later "/*" would search the
			// same tail again, which is quadratic over a page full of them.
			return len(data)
		default:
			if regexAllowedAt(data, i) {
				return skipRegexLiteral(data, i)
			}
		}
	}
	return i
}

// regexKeywords are the words after which a "/" starts a regular expression
// literal instead of dividing.
var regexKeywords = map[string]struct{}{
	"return": {}, "typeof": {}, "case": {}, "in": {}, "of": {}, "delete": {},
	"void": {}, "throw": {}, "new": {}, "else": {}, "do": {}, "instanceof": {},
	"yield": {}, "await": {},
}

// regexAllowedAt reports whether the "/" at i starts a regular expression
// literal, from the previous significant byte: after an operator, an opening
// bracket, a separator, a brace or one of the keywords above a regex is
// expected, after an identifier, a number, a closing bracket or a string the
// "/" divides.
func regexAllowedAt(data string, i int) bool {
	j := i - 1
	for j >= 0 && (data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r') {
		j--
	}
	if j < 0 {
		return true
	}
	switch data[j] {
	case '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '~', '^':
		return true
	}
	if !isIdentByte(data[j]) {
		return false
	}
	end := j + 1
	for j >= 0 && isIdentByte(data[j]) {
		j--
	}
	_, keyword := regexKeywords[data[j+1:end]]
	return keyword
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// skipRegexLiteral returns the index after the regular expression literal that
// starts at i, or i when the line holds no closing "/": a "/" that does not
// close on its line is not treated as a regex. A "/" inside a character class
// or after a backslash does not close it.
func skipRegexLiteral(data string, i int) int {
	inClass := false
	for j := i + 1; j < len(data) && data[j] != '\n' && data[j] != '\r'; j++ {
		switch data[j] {
		case '\\':
			j++
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				j++
				for j < len(data) && data[j] >= 'a' && data[j] <= 'z' {
					j++
				}
				return j
			}
		}
	}
	return i
}

// quotedStrings returns the quoted strings and template literals of an
// interpolation expression, one per line and with their quotes, so that the
// endpoints written in the expression are found and plain code is not.
func quotedStrings(expr string) string {
	expr = resolveTemplateLiterals(expr)
	var out strings.Builder
	for i := 0; i < len(expr); {
		switch expr[i] {
		case '"', '\'':
			if next := skipNonCode(expr, i); next > i {
				out.WriteString(expr[i:next] + "\n")
				i = next
				continue
			}
		case '`':
			if end, _, _, _, _ := scanTemplate(expr, i+1); end >= 0 {
				out.WriteString(expr[i:end+1] + "\n")
				i = end + 1
				continue
			}
		case '/':
			if next := skipNonCode(expr, i); next > i {
				i = next
				continue
			}
		}
		i++
	}
	return out.String()
}

// urlSchemes are the schemes of the URLs a page can request, with their "://".
var urlSchemes = []string{"https://", "http://", "wss://", "ws://"}

// hasURLSchemePrefix reports whether text starts with a URL scheme.
func hasURLSchemePrefix(text string) bool {
	for _, scheme := range urlSchemes {
		if len(text) >= len(scheme) && strings.EqualFold(text[:len(scheme)], scheme) {
			return true
		}
	}
	return false
}

// fullURLs returns the absolute URLs written in the static text that follows
// an interpolation. A bare path is not returned: there it is a fragment of the
// path the interpolation fills, not a request. A second interpolation cuts the
// span it sits in, so a URL written before it keeps its static path instead of
// taking the "${" of the interpolation as a trailing "$".
func fullURLs(text string) []string {
	if text == "" {
		return nil
	}
	var urls []string
	for _, span := range staticSpans(text) {
		fields := strings.FieldsFunc(span, func(r rune) bool {
			switch r {
			case ' ', '\t', '\n', '\r', '"', '\'', '`', '\\', '(', ')', '[', ']', '{', '}', '<', '>', ',', ';':
				return true
			}
			return false
		})
		for _, field := range fields {
			if hasURLSchemePrefix(field) {
				urls = append(urls, field)
			}
		}
	}
	return urls
}

// staticSpans returns the parts of text that are not inside a ${...}
// interpolation, which is where the static text of a template literal lives.
func staticSpans(text string) []string {
	var spans []string
	start := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\\':
			i++
		case '$':
			if i+1 < len(text) && text[i+1] == '{' {
				if close := skipInterpolation(text, i+2); close >= 0 {
					spans = append(spans, text[start:i])
					i = close
					start = close + 1
				}
			}
		}
	}
	return append(spans, text[start:])
}

// isDotRelative reports whether text starts with "./" or "../", a path from
// the document rather than a word such as "app/".
func isDotRelative(text string) bool {
	return strings.HasPrefix(text, "./") || strings.HasPrefix(text, "../")
}

// urlFollows reports whether a URL authority starts at i: right after the "//"
// of a scheme a URL has its host with no space in between, where "https:// x"
// is a label named https followed by a comment.
func urlFollows(data string, i int) bool {
	return i < len(data) && data[i] != ' ' && data[i] != '\t' && data[i] != '\n' && data[i] != '\r'
}

// isURLScheme reports whether text ends with a web URL scheme and its colon,
// such as "https:", that is not the end of a longer word.
func isURLScheme(text string) bool {
	for _, scheme := range []string{"https:", "http:", "wss:", "ws:"} {
		if len(text) < len(scheme) || !strings.EqualFold(text[len(text)-len(scheme):], scheme) {
			continue
		}
		if before := len(text) - len(scheme) - 1; before >= 0 {
			c := text[before]
			if c == '_' || c == '-' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
				continue
			}
		}
		return true
	}
	return false
}
