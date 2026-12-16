package utils

import (
	"regexp"
	"strconv"
	"strings"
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
	graphqlVariableRegex      = regexp.MustCompile(`\$(\w+)\s*:\s*(\[)?\s*(\w+)`)

	graphqlAbsoluteEndpointRegex = regexp.MustCompile("[\"'`](https?://[\\w.-]+(?::\\d+)?(?:/[\\w.-]+)*/(?:graphql|gql))[\"'`]")
	graphqlRelativeEndpointRegex = regexp.MustCompile("[\"'`]((?:/[\\w.-]+)*/(?:graphql|gql))[\"'`]")
)

// maxGraphQLDocumentLen bounds the string literal read for one document, so a
// stray quote cannot make it read the rest of a bundle.
const maxGraphQLDocumentLen = 64 << 10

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
		if !balancedBraces(text) {
			continue
		}
		doc := document{kind: body[loc[4]:loc[5]], name: body[loc[6]:loc[7]], text: text}
		if doc.kind == "fragment" {
			if _, seen := fragments[doc.name]; !seen {
				fragments[doc.name] = doc.text
			}
			continue
		}
		queries = append(queries, doc)
	}

	var operations []GraphQLOperation
	seen := map[string]bool{}
	for _, query := range queries {
		full, ok := withFragments(query.text, fragments)
		if !ok || seen[full] {
			continue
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
		case 'u':
			if i+4 < end {
				if r, err := strconv.ParseUint(body[i+1:i+5], 16, 16); err == nil {
					b.WriteRune(rune(r))
					i += 4
					continue
				}
			}
			return "", i, false
		default:
			b.WriteByte(body[i])
		}
	}
	return "", end, false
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
// turn, in the order they are first used.
func withFragments(query string, fragments map[string]string) (string, bool) {
	var parts []string
	added := map[string]bool{}
	pending := []string{query}
	for len(pending) > 0 {
		text := pending[0]
		pending = pending[1:]
		for _, match := range graphqlSpreadRegex.FindAllStringSubmatch(text, -1) {
			name := match[1]
			if name == "on" || added[name] {
				continue
			}
			fragment, ok := fragments[name]
			if !ok {
				return "", false
			}
			added[name] = true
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
	header, _, _ := strings.Cut(query, "{")
	for _, match := range graphqlVariableRegex.FindAllStringSubmatch(header, -1) {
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
		if match[2] == "[" {
			value = []any{value}
		}
		variables[match[1]] = value
	}
	return variables
}
