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
			out.WriteByte(data[i])
			i++
			continue
		}
		end, static, after, hasInterpolation := scanTemplate(data, i+1)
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
		}
		i = end + 1
	}
	return out.String()
}

// scanTemplate scans a template literal whose content starts at from. It
// returns the index of the closing backtick, the static text before the first
// interpolation, the literal text right after that interpolation up to the
// closing backtick, and whether there is an interpolation. The end is -1 when
// the literal is not closed.
func scanTemplate(data string, from int) (end int, static, after string, hasInterpolation bool) {
	staticEnd, afterStart := -1, -1
	for i := from; i < len(data); i++ {
		switch data[i] {
		case '\\':
			i++
		case '`':
			if staticEnd < 0 {
				return i, "", "", false
			}
			return i, data[from:staticEnd], data[afterStart:i], true
		case '$':
			if i+1 < len(data) && data[i+1] == '{' {
				close := skipInterpolation(data, i+2)
				if close < 0 {
					return -1, "", "", false
				}
				if staticEnd < 0 {
					staticEnd, afterStart = i, close+1
				}
				i = close
			}
		}
	}
	return -1, "", "", false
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
		case '"', '\'':
			quote := data[i]
			for i++; i < len(data) && data[i] != quote; i++ {
				if data[i] == '\\' {
					i++
				}
			}
		case '`':
			end, _, _, _ := scanTemplate(data, i+1)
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
