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
			if keepTemplatePrefix(static, after) {
				out.WriteString(static)
			}
			out.WriteByte('`')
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
	if strings.ContainsAny(static, "?#") {
		return strings.HasSuffix(static, "=") || strings.HasSuffix(static, "&")
	}
	return strings.HasSuffix(static, "/") && (after == "" || after[0] == '?' || after[0] == '#')
}

// skipNonCode returns the index after the comment or quoted string that starts
// at i, or i when none starts there. A quoted string ends on its line: an
// unclosed quote is not a string. "//" right after a URL scheme such as
// "https:" is part of a URL, not a comment.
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
			if isURLScheme(data[:i]) {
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
