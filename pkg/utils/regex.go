package utils

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var (
	BodyA0 = `(?:`
	BodyB0 = `(`
	BodyC0 = `(?:[\.]{1,2}/[A-Za-z0-9\-_/\\?&@\.?=%]+)`
	BodyC1 = `|(https?://[A-Za-z0-9_\-\.]+(?::\d{1,5})?([\.]{0,2})?\/[A-Za-z0-9\-_/\\?&@\.?=%]+)`
	BodyC2 = `|(/[A-Za-z0-9\-_/\\?&@\.%]+\.(aspx?|action|cfm|cgi|do|pl|css|x?html?|js(p|on)?|pdf|php5?|py|rss))`
	BodyC3 = `|([A-Za-z0-9\-_?&@\.%]+/[A-Za-z0-9/\\\-_?&@\.%]+\.(aspx?|action|cfm|cgi|do|pl|css|x?html?|js(p|on)?|pdf|php5?|py|rss))`
	BodyB1 = `)`
	BodyA1 = `)`
	// pageBodyRegex extracts endpoints from page body
	pageBodyRegex = regexp.MustCompile(BodyA0 + BodyB0 + BodyC0 + BodyC1 + BodyC2 + BodyC3 + BodyB1 + BodyA1)

	// jsQuery is the optional query or fragment of a JS endpoint. It ends at a
	// quote or a backtick, and never takes a "${": a template interpolation is
	// resolved by resolveTemplateLiterals before the match, and outside a
	// template literal "${" is not part of an endpoint.
	jsQuery = `(?:[\?|#](?:[^"'` + "`" + `$]|\$[^{"'` + "`" + `])+\$?)?`

	JsA0 = `(?:"|'|` + "`" + `|\s)`
	JsB0 = `(`
	JsC0 = `((https?://[A-Za-z0-9_\-.]+(?:\:\d{1,5})?)+([\.]{1,2})?/[A-Za-z0-9/\-_\\.%]+` + jsQuery + `)`
	JsC1 = `|((\.{1,2}/)?[a-zA-Z0-9\-_/\\%]+\.(aspx?|js(?:on|p)?|html|php5?|action|do)` + jsQuery + `)`
	JsC2 = `|((\.{0,2}/)[a-zA-Z0-9\-_/\\%]+(?:/|\\)[a-zA-Z0-9\-_]{3,}` + jsQuery + `)`
	JsC3 = `|((\.{0,2})[a-zA-Z0-9\-_/\\%]{3,}/)`
	JsB1 = `)`
	JsA1 = `(?:\\?"|'|` + "`" + `|\s)`
	// relativeEndpointsRegex is the regex to find endpoints in js files.
	relativeEndpointsRegex = regexp.MustCompile(JsA0 + JsB0 + JsC0 + JsC1 + JsC2 + JsC3 + JsB1 + JsA1)
)

// ExtractBodyEndpoints extracts body endpoints from a data item
func ExtractBodyEndpoints(data string) []string {
	matches := []string{}
	unique := make(map[string]struct{})

	relativeMatches := pageBodyRegex.FindAllStringSubmatch(unescapeURLChars(data), -1)
	for _, match := range relativeMatches {
		if len(match) < 2 {
			continue
		}
		if _, ok := unique[match[1]]; ok {
			continue
		}
		unique[match[1]] = struct{}{}
		matches = append(matches, match[1])
	}
	return matches
}

// ExtractRelativeEndpoints extracts relative endpoints from a data item
func ExtractRelativeEndpoints(data string) []string {
	matches := []string{}
	unique := make(map[string]struct{})

	relativeMatches := relativeEndpointsRegex.FindAllStringSubmatch(resolveTemplateLiterals(unescapeURLChars(data)), -1)
	for _, match := range relativeMatches {
		if len(match) < 2 {
			continue
		}
		if _, ok := unique[match[1]]; ok {
			continue
		}

		unique[match[1]] = struct{}{}
		matches = append(matches, match[1])
	}
	return matches
}

// unescapeURLChars decodes the JSON and JS escapes that hide URL characters,
// otherwise the backslash ends up in extracted paths and absolute URLs lose
// their scheme: "\/" for "/", and \uXXXX escapes such as the "\u002F" that
// serializers like the one behind Nuxt's __NUXT__ state write for every "/". Quotes, backslashes and other characters
// that end a match stay escaped, so decoding never opens or closes a string.
func unescapeURLChars(data string) string {
	if strings.Contains(data, `\u`) {
		data = unicodeEscapeRegex.ReplaceAllStringFunc(data, decodeURLCharEscape)
	}
	return strings.ReplaceAll(data, `\/`, "/")
}

// unicodeEscapeRegex takes the extra backslashes of an escape that is escaped
// again, as in a JSON document held in a JS string literal. An optional
// trailing '{' is matched so \u0024{ is not decoded into template interpolation
// syntax "${" before resolveTemplateLiterals runs.
var unicodeEscapeRegex = regexp.MustCompile(`\\+u([0-9a-fA-F]{4})\{?`)

func decodeURLCharEscape(escape string) string {
	suffix := ""
	hexPart := escape
	if strings.HasSuffix(escape, "{") {
		suffix = "{"
		hexPart = escape[:len(escape)-1]
	}
	code, err := strconv.ParseUint(hexPart[len(hexPart)-4:], 16, 16)
	if err != nil || !isURLChar(rune(code)) || (rune(code) == '$' && suffix == "{") {
		return escape
	}
	return string(rune(code)) + suffix
}

func isURLChar(r rune) bool {
	return r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-._~:/?#[]@!$&()*+,;=%", r))
}
