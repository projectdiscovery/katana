package utils

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// GraphQLOperation is a query a script sends, ready to post as a GraphQL over
// HTTP body.
type GraphQLOperation struct {
	Name      string
	Query     string
	Variables map[string]any
}

var (
	// a document starts a string literal, after the whitespace a template
	// literal or a pretty-printed source keeps before it
	graphqlDocumentStartRegex = regexp.MustCompile("([\"'`])(?:\\s|\\\\[nrt])*(query|fragment)\\s+([A-Za-z_]\\w*)")
	graphqlSpreadRegex        = regexp.MustCompile(`\.\.\.\s*([A-Za-z_]\w*)`)
	graphqlFragmentRegex      = regexp.MustCompile(`\bfragment\s+([A-Za-z_]\w*)\s+on\b`)
	graphqlVariableRegex      = regexp.MustCompile(`\$(\w+)\s*:\s*((?:\[\s*)*)(\w+)`)

	graphqlAbsoluteEndpointRegex = regexp.MustCompile("[\"'`](https?://[\\w.-]+(?::\\d+)?(?:/[\\w.-]+)*/(?:graphql|gql)/?(?:\\?[^\"'`\\s]*)?)[\"'`]")
	graphqlRelativeEndpointRegex = regexp.MustCompile("[\"'`]((?:/[\\w.-]+)*/(?:graphql|gql)/?(?:\\?[^\"'`\\s]*)?)[\"'`]")
)

// maxGraphQLDocumentLen bounds the string literal read for one document, so a
// stray quote cannot make it read the rest of a bundle.
const maxGraphQLDocumentLen = 64 << 10

// fragments are shared between queries, so appending them can make each query
// far larger than its literal; these bound one assembled query and all of them
const (
	maxGraphQLQueryLen      = 256 << 10
	maxGraphQLOperationsLen = 4 << 20
)

// GraphQLOperations returns the queries a script holds as text, each with the
// fragments it uses appended and placeholder values for its variables. Every
// way a client keeps a document (a plain string, a template literal, or the
// source graphql-tag keeps next to its parsed form) leaves the text in a string
// literal. Mutations and subscriptions are left out, as they change state or
// hold a connection open, and so is a query whose fragment is not in the script.
func GraphQLOperations(body string) []GraphQLOperation {
	if !strings.Contains(body, "query") {
		return nil
	}
	type document struct{ kind, name, text string }
	var queries []document
	fragments := map[string]string{}
	// read up to, per quote character: a match before it lies inside a string
	// already read, as an escaped quote does, and reading it again would let a
	// crafted script rescan the same window once per match
	readTo := map[byte]int{}
	for _, loc := range graphqlDocumentStartRegex.FindAllStringSubmatchIndex(body, -1) {
		quote := body[loc[2]]
		if loc[2] < readTo[quote] {
			continue
		}
		text, stop, ok := jsStringLiteral(body, loc[2])
		readTo[quote] = stop
		if !ok {
			continue
		}
		text = strings.TrimSpace(text)
		if !balancedBraces(graphqlSyntax(text)) {
			continue
		}
		doc := document{kind: body[loc[4]:loc[5]], name: body[loc[6]:loc[7]], text: text}
		if doc.kind == "fragment" {
			for _, name := range definedFragments(doc.text) {
				if _, seen := fragments[name]; !seen {
					fragments[name] = doc.text
				}
			}
			continue
		}
		queries = append(queries, doc)
	}

	var operations []GraphQLOperation
	seen := map[string]bool{}
	total := 0
	for _, query := range queries {
		full, ok := withFragments(query.text, fragments)
		if !ok || seen[full] {
			continue
		}
		if total += len(full); total > maxGraphQLOperationsLen {
			break
		}
		seen[full] = true
		operations = append(operations, GraphQLOperation{Name: query.name, Query: full, Variables: placeholderVariables(query.text)})
	}
	return operations
}

// GraphQLEndpoint returns the GraphQL endpoint a script names, preferring an
// absolute URL, as a relative one resolves against the page and a script can
// talk to another host.
func GraphQLEndpoint(body string) (string, bool) {
	if match := graphqlAbsoluteEndpointRegex.FindStringSubmatch(body); match != nil {
		return match[1], true
	}
	if match := graphqlRelativeEndpointRegex.FindStringSubmatch(body); match != nil {
		return match[1], true
	}
	return "", false
}

// jsStringLiteral returns the decoded content of the string literal whose
// opening quote is at start, and the offset where reading stopped.
func jsStringLiteral(body string, start int) (string, int, bool) {
	quote := body[start]
	end := min(len(body), start+1+maxGraphQLDocumentLen)
	var b strings.Builder
	for i := start + 1; i < end; i++ {
		c := body[i]
		switch {
		case c == quote:
			return b.String(), i, true
		case quote == '`' && c == '$' && i+1 < end && body[i+1] == '{':
			// an interpolation ends the text part; the rest is another part
			return b.String(), i, true
		case c != '\\':
			b.WriteByte(c)
			continue
		}
		if i+1 >= end {
			return "", end, false
		}
		i++
		switch body[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'x':
			r, ok := hexEscape(body, i+1, i+3, end)
			if !ok {
				return "", i, false
			}
			b.WriteRune(r)
			i += 2
		case 'u':
			r, next, ok := unicodeEscape(body, i, end)
			if !ok {
				return "", i, false
			}
			b.WriteRune(r)
			i = next
		default:
			b.WriteByte(body[i])
		}
	}
	return "", end, false
}

func hexEscape(body string, from, to, end int) (rune, bool) {
	if to > end || from >= to {
		return 0, false
	}
	r, err := strconv.ParseUint(body[from:to], 16, 32)
	if err != nil || r > 0x10FFFF {
		return 0, false
	}
	return rune(r), true
}

// unicodeEscape decodes the \u escape whose u is at i, in its \uXXXX or \u{X}
// form, joining a surrogate pair written as two escapes, and returns the
// offset of its last byte.
func unicodeEscape(body string, i, end int) (rune, int, bool) {
	if i+1 < end && body[i+1] == '{' {
		closing := strings.IndexByte(body[i+2:min(end, i+10)], '}')
		if closing < 0 {
			return 0, i, false
		}
		r, ok := hexEscape(body, i+2, i+2+closing, end)
		return r, i + 2 + closing, ok
	}
	r, ok := hexEscape(body, i+1, i+5, end)
	if !ok {
		return 0, i, false
	}
	if utf16.IsSurrogate(r) && i+10 < end && body[i+5] == '\\' && body[i+6] == 'u' {
		if low, ok := hexEscape(body, i+7, i+11, end); ok {
			if pair := utf16.DecodeRune(r, low); pair != utf16.DecodeRune(0, 0) {
				return pair, i + 10, true
			}
		}
	}
	return r, i + 4, true
}

// graphqlSyntax blanks out the strings and comments of a document, keeping
// every offset, so braces, spreads and definitions are read only from syntax.
func graphqlSyntax(text string) string {
	b := []byte(text)
	blank := func(from, to int) {
		for j := from; j < to && j < len(b); j++ {
			if b[j] != '\n' {
				b[j] = ' '
			}
		}
	}
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '#':
			end := strings.IndexByte(text[i:], '\n')
			if end < 0 {
				end = len(text) - i
			}
			blank(i, i+end)
			i += end
		case strings.HasPrefix(text[i:], `"""`):
			end := i + 3
			for end < len(text) && !strings.HasPrefix(text[end:], `"""`) {
				if text[end] == '\\' {
					end++
				}
				end++
			}
			blank(i+3, end)
			i = end + 2
		case b[i] == '"':
			end := i + 1
			for end < len(text) && text[end] != '"' && text[end] != '\n' {
				if text[end] == '\\' {
					end++
				}
				end++
			}
			blank(i+1, end)
			i = end
		}
	}
	return string(b)
}

func definedFragments(text string) []string {
	var names []string
	for _, match := range graphqlFragmentRegex.FindAllStringSubmatch(graphqlSyntax(text), -1) {
		names = append(names, match[1])
	}
	return names
}

func balancedBraces(text string) bool {
	depth := 0
	for _, c := range text {
		switch c {
		case '{':
			depth++
		case '}':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0 && strings.HasSuffix(text, "}")
}

// withFragments appends the fragments query spreads, and those they spread in
// turn, in the order they are first used. A fragment the query text defines
// itself, as a generated document does, is already there.
func withFragments(query string, fragments map[string]string) (string, bool) {
	var parts []string
	added := map[string]bool{}
	define := func(text string) {
		for _, name := range definedFragments(text) {
			added[name] = true
		}
	}
	define(query)
	size := len(query)
	pending := []string{query}
	for len(pending) > 0 {
		text := pending[0]
		pending = pending[1:]
		for _, match := range graphqlSpreadRegex.FindAllStringSubmatch(graphqlSyntax(text), -1) {
			name := match[1]
			if name == "on" || added[name] {
				continue
			}
			fragment, ok := fragments[name]
			if !ok {
				return "", false
			}
			if size += len(fragment) + 1; size > maxGraphQLQueryLen {
				return "", false
			}
			define(fragment)
			parts = append(parts, fragment)
			pending = append(pending, fragment)
		}
	}
	return strings.Join(append([]string{query}, parts...), "\n"), true
}

// placeholderVariables gives each variable a value of its type where the type
// is a built-in scalar or an ID, so the server runs the query instead of
// rejecting it for a missing argument. Other types are left out.
func placeholderVariables(query string) map[string]any {
	variables := map[string]any{}
	for _, match := range graphqlVariableRegex.FindAllStringSubmatch(operationHeader(query), -1) {
		var value any
		switch typ := match[3]; {
		case typ == "String":
			value = "katana"
		case typ == "Int":
			value = 1
		case typ == "Float":
			value = 1.5
		case typ == "Boolean":
			value = true
		case strings.HasSuffix(typ, "ID"):
			value = "1"
		default:
			continue
		}
		for range strings.Count(match[2], "[") {
			value = []any{value}
		}
		variables[match[1]] = value
	}
	return variables
}

// operationHeader is the text before the selection set, read past the braces
// of an object default value in the variable definitions.
func operationHeader(query string) string {
	syntax := graphqlSyntax(query)
	depth := 0
	for i, c := range syntax {
		switch c {
		case '(':
			depth++
		case ')':
			depth--
		case '{':
			if depth <= 0 {
				return syntax[:i]
			}
		}
	}
	return syntax
}
