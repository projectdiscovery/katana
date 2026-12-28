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
	// literal or a pretty-printed source keeps before it, or comments and
	// template parts before the operation; a comment stops before the quote
	// that closes the JavaScript literal
	graphqlDocumentStartRegex = regexp.MustCompile("(\"" + graphqlDocumentPrefixPattern(`"`) + "|'" + graphqlDocumentPrefixPattern(`'`) + "|`" + graphqlDocumentPrefixPattern("`") + ")(query|fragment)\\s+([A-Za-z_]\\w*)")
	graphqlQueryRegex         = regexp.MustCompile(`\bquery\s+([A-Za-z_]\w*)`)
	graphqlSpreadRegex        = regexp.MustCompile(`\.\.\.\s*([A-Za-z_]\w*)`)
	graphqlFragmentRegex      = regexp.MustCompile(`\bfragment\s+([A-Za-z_]\w*)\s+on\b`)
	graphqlVariableRegex      = regexp.MustCompile(`\$(\w+)\s*:\s*((?:\[\s*)*)(\w+)`)

	// absolute endpoints include explicit http(s) URLs and protocol-relative
	// URLs, with or without a trailing slash or query string
	graphqlAbsoluteEndpointRegex = regexp.MustCompile("(?i)[\"'`]((?:https?:)?//(?:[\\w.-]+|\\[[0-9a-f:]+\\])(?::\\d+)?(?:/[\\w.~-]+)*/(?:graphql|gql)/?(?:\\?[^\"'`\\s]*)?)[\"'`]")
	// relative endpoints start with / (optionally after a template prefix) or
	// ../, avoiding MIME types like application/graphql and ./ module imports
	graphqlRelativeEndpointRegex = regexp.MustCompile("(?i)[\"'`](?:\\$\\{[^{}]*\\})?((?:/(?:[\\w.~-]+/)*|(?:\\.\\./)+(?:[\\w.~-]+/)*)(?:graphql|gql)/?(?:\\?[^\"'`\\s]*)?)[\"'`]")
)

// graphqlDocumentPrefixPattern matches the whitespace, comments and template
// parts a document keeps before its first keyword, stopping a comment at the
// quote that closes its JavaScript literal.
func graphqlDocumentPrefixPattern(quote string) string {
	return "(?:\\s|\\\\[nrt]|#(?:[^" + quote + "\\n\\r\\\\]|\\\\.)*(?:\\\\[nrt]|[\\n\\r])|\\$\\{[^{}]*\\})*"
}

// interpolationMark stands in for a template interpolation in a decoded
// document, so one inside an argument list can be told from a fragment
// embedded between definitions.
const interpolationMark = "\x00"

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
	// header is the text from the operation's definition on, which its
	// variables are read from
	type document struct{ kind, name, text, header string }
	var queries []document
	fragments := map[string]string{}
	// matches before coveredTo lie inside a valid string already read, and
	// readTo tracks failed scans, and unbalanced literals once the reread
	// budget is spent, per quote so an unmatched quote cannot hide valid
	// queries using a different quote character
	coveredTo := 0
	reread := 0
	rereadBudget := 4 * len(body)
	readTo := map[byte]int{}
	for _, loc := range graphqlDocumentStartRegex.FindAllStringSubmatchIndex(body, -1) {
		start := loc[2]
		quote := body[start]
		if start < coveredTo || start < readTo[quote] {
			continue
		}
		text, stop, ok := jsStringLiteral(body, start)
		if !ok {
			if stop > readTo[quote] {
				readTo[quote] = stop
			}
			continue
		}
		interpolated := strings.Contains(text, interpolationMark) && interpolatedArgument(graphqlSyntax(text))
		text = strings.TrimSpace(strings.ReplaceAll(text, interpolationMark, ""))
		syntax := graphqlSyntax(text)
		// only a literal that holds a document covers the text it spans: a
		// stray quote, as in a comment, can pair with the opening quote of a
		// later string and would hide every query in between. Once the bytes
		// reread from such literals exceed the budget, an unbalanced literal
		// covers its span for its own quote only, so repeated matches inside
		// one cannot rescan its whole window each time
		if !balancedBraces(syntax) {
			if reread += stop - start; reread > rereadBudget && stop > readTo[quote] {
				readTo[quote] = stop
			}
			continue
		}
		if stop > coveredTo {
			coveredTo = stop
		}
		if interpolated {
			continue
		}
		// take the names from the decoded document, since escapes in the raw
		// script can cut a name short or spell another operation, and send
		// each query a document defines under its own operation name
		if defined := topLevelQueries(syntax); len(defined) > 0 {
			for _, query := range defined {
				queries = append(queries, document{kind: "query", name: query.name, text: text, header: text[query.offset:]})
			}
		}
		for _, def := range graphqlFragmentDefinitions(text, syntax) {
			if _, seen := fragments[def.name]; !seen {
				fragments[def.name] = def.text
			}
		}
	}

	var operations []GraphQLOperation
	seen := map[string]bool{}
	seenQuery := map[string]bool{}
	failedFragments := map[string]bool{}
	total := 0
	for _, query := range queries {
		key := query.name + "\x00" + query.text
		if seenQuery[key] {
			// a repeat builds and hashes a key as long as its literal, so it
			// is charged like a failed query
			if total += len(query.text); total > maxGraphQLOperationsLen {
				break
			}
			continue
		}
		seenQuery[key] = true
		full, ok, charged := withFragments(query.text, fragments, failedFragments)
		if charged > 0 {
			total += charged
			if total > maxGraphQLOperationsLen {
				break
			}
		}
		if !ok || seen[query.name+"\x00"+full] {
			continue
		}
		if total += len(full); total > maxGraphQLOperationsLen {
			break
		}
		seen[query.name+"\x00"+full] = true
		operations = append(operations, GraphQLOperation{Name: query.name, Query: full, Variables: placeholderVariables(query.header)})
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
	end := min(len(body), start+1+maxGraphQLDocumentLen+1)
	var b strings.Builder
	for i := start + 1; i < end; i++ {
		c := body[i]
		switch {
		case c == quote:
			return b.String(), i, true
		case quote == '`' && c == '$' && i+1 < end && body[i+1] == '{':
			// skip the interpolation and keep reading the rest of the template
			depth := 1
			i += 2
			for i < end && depth > 0 {
				switch body[i] {
				case '{':
					depth++
				case '}':
					depth--
				}
				i++
			}
			if depth > 0 {
				return "", end, false
			}
			b.WriteString(interpolationMark)
			i--
			continue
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
			if b[j] != '\n' && b[j] != '\r' {
				b[j] = ' '
			}
		}
	}
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '#':
			end := strings.IndexAny(text[i:], "\r\n")
			if end < 0 {
				end = len(text) - i
			}
			blank(i, i+end)
			i += end
		case strings.HasPrefix(text[i:], `"""`):
			end := i + 3
			for end < len(text) && !strings.HasPrefix(text[end:], `"""`) {
				// the only escape in a block string is a backslash directly
				// before three quotes
				if strings.HasPrefix(text[end:], `\"""`) {
					end += 3
				}
				end++
			}
			blank(i+3, end)
			i = end + 2
		case b[i] == '"':
			end := i + 1
			for end < len(text) && text[end] != '"' && text[end] != '\n' && text[end] != '\r' {
				if text[end] == '\\' && end+1 < len(text) && text[end+1] != '\n' && text[end+1] != '\r' {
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

type graphqlFragmentDefinition struct{ name, text string }

type graphqlQueryDefinition struct {
	name   string
	offset int
}

// topLevelQueries lists the query operations defined at top-level depth in
// syntax, with the offset each definition starts at, ignoring fields named
// query inside a body.
func topLevelQueries(syntax string) []graphqlQueryDefinition {
	var defs []graphqlQueryDefinition
	depth := 0
	pos := 0
	for _, loc := range graphqlQueryRegex.FindAllStringSubmatchIndex(syntax, -1) {
		for ; pos < loc[0]; pos++ {
			switch syntax[pos] {
			case '{', '(', '[':
				depth++
			case '}', ')', ']':
				depth--
			}
		}
		if depth == 0 && startsDefinition(syntax[:loc[0]]) {
			defs = append(defs, graphqlQueryDefinition{name: syntax[loc[2]:loc[3]], offset: loc[0]})
		}
	}
	return defs
}

// startsDefinition reports whether a query keyword with this text before it
// starts a definition: it is the first token of the document or follows the
// closing brace of the definition before it. A name after another keyword, as
// in a fragment named query, is no operation.
func startsDefinition(before string) bool {
	before = strings.TrimRightFunc(before, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == ',' || r == '\uFEFF'
	})
	return before == "" || before[len(before)-1] == '}'
}

// interpolatedArgument reports whether a template interpolation sits inside an
// argument list or a variable default, where removing it leaves a value out
// and the server would only answer with a syntax error.
func interpolatedArgument(syntax string) bool {
	depth := 0
	for i := 0; i < len(syntax); i++ {
		switch syntax[i] {
		case '(':
			depth++
		case ')':
			depth--
		case interpolationMark[0]:
			if depth > 0 {
				return true
			}
		}
	}
	return false
}

// graphqlFragmentDefinitions lists each top-level fragment a document defines
// with its own definition text, so a query appends only the fragments it uses.
func graphqlFragmentDefinitions(text, syntax string) []graphqlFragmentDefinition {
	var defs []graphqlFragmentDefinition
	depth := 0
	pos := 0
	for _, loc := range graphqlFragmentRegex.FindAllStringSubmatchIndex(syntax, -1) {
		if loc[0] < pos {
			continue
		}
		for ; pos < loc[0]; pos++ {
			switch syntax[pos] {
			case '{', '(', '[':
				depth++
			case '}', ')', ']':
				depth--
			}
		}
		if depth != 0 {
			continue
		}
		open := strings.IndexByte(syntax[loc[1]:], '{')
		if open < 0 {
			continue
		}
		open += loc[1]
		braceDepth := 0
		end := -1
		for i := open; i < len(syntax); i++ {
			switch syntax[i] {
			case '{':
				braceDepth++
			case '}':
				braceDepth--
				if braceDepth == 0 {
					end = i
					i = len(syntax)
				}
			}
		}
		if end < 0 {
			continue
		}
		defs = append(defs, graphqlFragmentDefinition{name: text[loc[2]:loc[3]], text: strings.TrimSpace(text[loc[0] : end+1])})
		pos = end + 1
	}
	return defs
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
	return depth == 0 && strings.HasSuffix(strings.TrimSpace(text), "}")
}

// withFragments appends the fragments query spreads, and those they spread in
// turn, in the order they are first used. A fragment the query text defines
// itself, as a generated document does, is already there. A query that defines
// fragments itself expands them fresh, since they can satisfy a fragment that
// failed before. A failed root fragment is cached, and the bytes already
// assembled are returned to charge the query total.
func withFragments(query string, fragments map[string]string, failed map[string]bool) (string, bool, int) {
	var parts []string
	added := map[string]bool{}
	define := func(text string) {
		for _, name := range definedFragments(text) {
			added[name] = true
		}
	}
	type pendingFragment struct{ text, root string }
	define(query)
	hasLocalDefinitions := len(added) > 0
	size := len(query)
	rootSizes := map[string]int{}
	pending := []pendingFragment{{text: query}}
	for len(pending) > 0 {
		item := pending[0]
		pending = pending[1:]
		for _, match := range graphqlSpreadRegex.FindAllStringSubmatch(graphqlSyntax(item.text), -1) {
			name := match[1]
			if name == "on" || added[name] {
				continue
			}
			root := item.root
			if root == "" {
				root = name
			}
			if failed[root] && !hasLocalDefinitions {
				return "", false, size
			}
			fragment, ok := fragments[name]
			if !ok {
				failed[root] = true
				return "", false, size
			}
			step := len(fragment) + 1
			rootSizes[root] += step
			if size += step; size > maxGraphQLQueryLen {
				if rootSizes[root] > maxGraphQLQueryLen {
					failed[root] = true
				}
				return "", false, size
			}
			define(fragment)
			parts = append(parts, fragment)
			pending = append(pending, pendingFragment{text: fragment, root: root})
		}
	}
	return strings.Join(append([]string{query}, parts...), "\n"), true, 0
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
		case strings.HasSuffix(typ, "UUID"), strings.HasSuffix(typ, "GUID"):
			// a scalar that checks the UUID format rejects "1"
			value = "00000000-0000-0000-0000-000000000000"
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
