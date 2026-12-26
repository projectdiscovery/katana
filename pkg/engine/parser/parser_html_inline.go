package parser

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
)

var (
	// cssURLRegex matches url(...) with an optional quote. A CSS escape (\20 ,
	// \2e, \/) can sit inside the value, and the space that ends a hex escape
	// is part of it, so the value is read as tokens and decoded afterwards.
	cssURLRegex = regexp.MustCompile(`(?i)url\(\s*(?:"((?:[^"\\]|\\(?:\r\n|[\n\r\f])|\\.)*)"|'((?:[^'\\]|\\(?:\r\n|[\n\r\f])|\\.)*)'|((?:[^)\s'"\\]|\\(?:[0-9a-f]{1,6}(?:\r\n|[ \t\r\n\f])?|\r\n|[\n\r\f]|[^\r\n\f]))*))\s*\)`)
	// cssImportRegex matches @import "..." and @import '...'; the url(...)
	// form is found by cssURLRegex
	cssImportRegex = regexp.MustCompile(`(?i)@import\s+(?:"((?:[^"\\]|\\(?:\r\n|[\n\r\f])|\\.)*)"|'((?:[^'\\]|\\(?:\r\n|[\n\r\f])|\\.)*)')`)
	// cssImageSetRegex matches the opening of an image-set() function, with
	// the -webkit- prefix browsers accept too
	cssImageSetRegex = regexp.MustCompile(`(?i)(?:-webkit-)?image-set\(`)
	// cssEscapeRegex matches one CSS escape: up to six hex digits with an
	// optional whitespace, any other character after the backslash, or a line
	// continuation, which a string keeps as nothing at all
	cssEscapeRegex = regexp.MustCompile(`(?i)\\(?:([0-9a-f]{1,6})(?:\r\n|[ \t\r\n\f])?|([^\r\n\f])|(\r\n|\r|\n|\f))`)
	// jsEscapeRegex matches one JavaScript string escape
	jsEscapeRegex = regexp.MustCompile(`\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|([\s\S]))`)
	// handlerNavigationRegex matches the navigations an inline event handler
	// makes with a string literal: location = '/x', location.href = '/x',
	// location.assign('/x'), location.replace('/x') on the global, window,
	// document, self, top or parent location, and window.open('/x'). Space is
	// allowed around the dots, the equals sign and the parenthesis. The
	// leading group keeps a name such as user.location, reopen or xhr.open,
	// which is not a navigation, from matching. String literals may hold escapes.
	handlerNavigationRegex = regexp.MustCompile(`(?:^|[^\w$.])(?:(?:(?:window|document|self|top|parent)\s*\.\s*)?location(?:\s*\.\s*href)?\s*=\s*(?:"((?:[^"\\]|\\.)+)"|'((?:[^'\\]|\\.)+)')|(?:(?:window|document|self|top|parent)\s*\.\s*)?location\s*\.\s*(?:assign|replace)\s*\(\s*(?:"((?:[^"\\]|\\.)+)"|'((?:[^'\\]|\\.)+)')|window\s*\.\s*open\s*\(\s*(?:"((?:[^"\\]|\\.)+)"|'((?:[^'\\]|\\.)+)'))`)
)

// endsExpression reports whether the text after a string literal ends the
// expression. Spaces and JavaScript comments are skipped. Then the literal
// ends the expression when nothing follows, or a ; , ) } does, or when a new
// line follows and the next token does not continue the expression (a line
// break ends a statement, so "location = '/x'<newline>return false" is complete
// and "'/x'<newline>+ id" is not).
func endsExpression(rest string) bool {
	newline := false
	for rest != "" {
		switch {
		case rest[0] == '\n' || rest[0] == '\r':
			newline = true
			rest = rest[1:]
		case strings.HasPrefix(rest, "\u2028") || strings.HasPrefix(rest, "\u2029"):
			newline = true
			rest = rest[3:]
		case rest[0] == ' ' || rest[0] == '\t' || rest[0] == '\f':
			rest = rest[1:]
		case strings.HasPrefix(rest, "/*"):
			end := strings.Index(rest[2:], "*/")
			if end < 0 {
				return false
			}
			if strings.ContainsAny(rest[2:2+end], "\r\n") {
				newline = true
			}
			rest = rest[end+4:]
		case strings.HasPrefix(rest, "//"):
			end := strings.IndexAny(rest, "\r\n\u2028\u2029")
			if end < 0 {
				return true
			}
			rest = rest[end:]
		default:
			if strings.ContainsRune(";,)}", rune(rest[0])) {
				return true
			}
			return newline && !strings.ContainsRune("+-*/%.[(?:=&|<>^`", rune(rest[0]))
		}
	}
	return true
}

// firstSubmatch returns the first non-empty capture group
func firstSubmatch(match []string) string {
	for _, group := range match[1:] {
		if group != "" {
			return group
		}
	}
	return ""
}

// decodeCSSEscapes replaces the CSS escapes of a token with the characters they stand for
func decodeCSSEscapes(value string) string {
	if !strings.Contains(value, "\\") {
		return value
	}
	return cssEscapeRegex.ReplaceAllStringFunc(value, func(escape string) string {
		match := cssEscapeRegex.FindStringSubmatch(escape)
		if match[1] != "" {
			if code, err := strconv.ParseInt(match[1], 16, 32); err == nil && code > 0 && utf8.ValidRune(rune(code)) {
				return string(rune(code))
			}
			return "\uFFFD"
		}
		if match[3] != "" {
			// a backslash before a newline continues the string, so it stands
			// for nothing and the two halves are one reference
			return ""
		}
		return match[2]
	})
}

// decodeJSEscapes replaces the escapes of a JavaScript string literal with the characters they stand for
func decodeJSEscapes(value string) string {
	if !strings.Contains(value, "\\") {
		return value
	}
	return jsEscapeRegex.ReplaceAllStringFunc(value, func(escape string) string {
		match := jsEscapeRegex.FindStringSubmatch(escape)
		for _, hex := range match[1:4] {
			if hex != "" {
				if code, err := strconv.ParseInt(hex, 16, 32); err == nil && utf8.ValidRune(rune(code)) {
					return string(rune(code))
				}
				return escape
			}
		}
		switch match[4] {
		case "n", "r", "t", "b", "f", "v", "0":
			// control characters cannot be part of a URL to request
			return ""
		}
		return match[4]
	})
}

// cssScan is what one pass over a CSS text finds: the quoted strings, the
// comments and the url(...) tokens, as [start,end) spans.
type cssScan struct {
	strings  [][]int
	comments [][]int
	urls     [][]int
}

// scanCSS finds the quoted strings, comments and url(...) tokens of a CSS text
// in one pass. A quote inside a comment opens nothing, a /* inside an unquoted
// url is part of the URL, and a string that reaches an unescaped newline ends
// there, as CSS tokenization ends a bad string.
func scanCSS(css string) cssScan {
	var scan cssScan
	for i := 0; i < len(css); {
		switch {
		case css[i] == '\\':
			i += 2
		case strings.HasPrefix(css[i:], "/*"):
			end := strings.Index(css[i+2:], "*/")
			if end < 0 {
				scan.comments = append(scan.comments, []int{i, len(css)})
				return scan
			}
			span := []int{i, i + 2 + end + 2}
			scan.comments = append(scan.comments, span)
			i = span[1]
		case css[i] == '"' || css[i] == '\'':
			span := cssStringSpan(css, i)
			scan.strings = append(scan.strings, span)
			i = span[1]
		case hasURLFunction(css, i):
			span := cssURLTokenSpan(css, i)
			scan.urls = append(scan.urls, span)
			i = span[1]
		default:
			i++
		}
	}
	return scan
}

func isCSSHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// cssStringSpan returns the span of the string that starts at start. A string
// not closed on its line ends at the newline, which is where CSS tokenization
// ends a bad string, so the text after it is CSS again.
func cssStringSpan(css string, start int) []int {
	quote := css[start]
	for i := start + 1; i < len(css); i++ {
		switch css[i] {
		case '\\':
			if i+1 >= len(css) {
				break
			}
			if strings.HasPrefix(css[i+1:], "\r\n") {
				i += 2
			} else if isCSSHexByte(css[i+1]) {
				end := i + 1
				for end < len(css) && end-i-1 < 6 && isCSSHexByte(css[end]) {
					end++
				}
				if end < len(css) {
					if strings.HasPrefix(css[end:], "\r\n") {
						end += 2
					} else if strings.IndexByte(" \t\n\r\f", css[end]) >= 0 {
						end++
					}
				}
				i = end - 1
			} else {
				i++
			}
		case quote:
			return []int{start, i + 1}
		case '\n', '\r', '\f':
			return []int{start, i}
		}
	}
	return []int{start, len(css)}
}

// hasURLFunction reports whether a url( function starts at i. A longer name
// ending in url(, such as myurl(, is a different function.
func hasURLFunction(css string, i int) bool {
	if len(css) < i+4 || !strings.EqualFold(css[i:i+4], "url(") {
		return false
	}
	return i == 0 || !isCSSNameByte(css[i-1])
}

// isCSSNameByte reports whether b can appear in a CSS name, which is what
// decides whether url( starts a function or ends a longer name.
func isCSSNameByte(b byte) bool {
	switch {
	case b == '-' || b == '_':
		return true
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	}
	return false
}

// cssURLTokenSpan returns the span of the url(...) token that starts at start,
// closing parenthesis included. Its contents are not comments, so a /* in an
// unquoted URL is part of the URL.
func cssURLTokenSpan(css string, start int) []int {
	i := start + 4
	for i < len(css) && strings.IndexByte(" \t\r\n\f", css[i]) >= 0 {
		i++
	}
	if i < len(css) && (css[i] == '"' || css[i] == '\'') {
		quote := css[i]
		i++
		for i < len(css) && css[i] != quote {
			if css[i] == '\\' {
				i++
			}
			i++
		}
		if i < len(css) {
			i++
		}
		// After a quoted url() argument, CSS allows whitespace and comments
		// before the closing ')'; a ')' inside a comment does not end the token.
		for i < len(css) && css[i] != ')' {
			if strings.HasPrefix(css[i:], "/*") {
				end := strings.Index(css[i+2:], "*/")
				if end < 0 {
					return []int{start, len(css)}
				}
				i += 2 + end + 2
				continue
			}
			if css[i] == '\\' {
				i++
			}
			i++
		}
		if i < len(css) {
			i++
		}
		return []int{start, i}
	}
	for i < len(css) && css[i] != ')' {
		if css[i] == '\\' {
			i++
		}
		i++
	}
	if i < len(css) {
		i++
	}
	return []int{start, i}
}

// cssSyntaxMask returns css with the text of comments, strings and url(...)
// tokens blanked, so a scan for structure sees only syntax. Indexes are kept.
func cssSyntaxMask(css string) []byte {
	mask := []byte(css)
	scan := scanCSS(css)
	for _, spans := range [][][]int{scan.comments, scan.strings, scan.urls} {
		for _, span := range spans {
			for i := span[0]; i < span[1] && i < len(mask); i++ {
				mask[i] = ' '
			}
		}
	}
	return mask
}

// cssReferenceURLs returns the url(...), @import and image-set() targets of a
// CSS text, without data: URIs and bare fragments
func cssReferenceURLs(css string) []string {
	var urls []string
	// url( inside a quoted string is text, not a function: a candidate such as
	// "img/myurl(1).png" must not yield a reference to 1. Both lists are walked
	// in order, so the check costs one cursor rather than one pass per match.
	scan := scanCSS(css)
	for _, regex := range []*regexp.Regexp{cssURLRegex, cssImportRegex} {
		stringCursor, urlCursor := 0, 0
		for _, match := range regex.FindAllStringSubmatchIndex(css, -1) {
			for stringCursor < len(scan.strings) && scan.strings[stringCursor][1] <= match[0] {
				stringCursor++
			}
			if stringCursor < len(scan.strings) && match[0] >= scan.strings[stringCursor][0] {
				continue
			}
			// the argument of a url() is a url, not a rule: an @import inside
			// it is text, and the url match itself starts at the span start
			for urlCursor < len(scan.urls) && scan.urls[urlCursor][1] <= match[0] {
				urlCursor++
			}
			if urlCursor < len(scan.urls) && match[0] > scan.urls[urlCursor][0] && match[0] < scan.urls[urlCursor][1] {
				continue
			}
			// firstSubmatch skips the whole match, which it keeps in its first slot
			groups := []string{css[match[0]:match[1]]}
			for i := 2; i < len(match); i += 2 {
				if match[i] < 0 {
					groups = append(groups, "")
					continue
				}
				groups = append(groups, css[match[i]:match[i+1]])
			}
			// decode before trimming: a capture that ends with a line
			// continuation would otherwise keep the backslash it stands for
			if value := strings.TrimSpace(decodeCSSEscapes(firstSubmatch(groups))); isCrawlableReference(value) {
				urls = append(urls, value)
			}
		}
	}
	return append(urls, cssImageSetReferences(css)...)
}

// cssImageSetReferences returns the images an image-set() function selects
// between. An argument is either a url(...), which cssURLRegex already finds,
// or a quoted string, which no other pattern in this file reads.
//
// The arguments of every function come from one pass over the text: the close of
// each opening parenthesis is recorded as it is met, so a long attribute costs
// one walk rather than one walk per candidate. The quoted strings are read from
// the same scan that knows about comments and url tokens, so a quote in a
// comment is not a candidate and a url( inside a candidate is not a function.
func cssImageSetReferences(css string) []string {
	matches := cssImageSetRegex.FindAllStringIndex(css, -1)
	if len(matches) == 0 {
		return nil
	}
	closes := cssParenthesisCloses(css)
	var urls []string
	for _, match := range matches {
		open := match[1] - 1
		close, ok := closes[open]
		if !ok {
			continue
		}
		args := css[open+1 : close]
		scan := scanCSS(args)
		mask := string(cssSyntaxMask(args))
		// the token before each position, from one forward pass: looking back
		// over the blanked strings per argument costs the square of the text
		before := cssPrecedingTokens(mask)
		urlCursor := 0
		for _, span := range scan.strings {
			for urlCursor < len(scan.urls) && scan.urls[urlCursor][1] <= span[0] {
				urlCursor++
			}
			if urlCursor < len(scan.urls) && span[0] >= scan.urls[urlCursor][0] {
				// the argument of a url(), already read by cssURLRegex
				continue
			}
			// type("image/avif") names a format, not a file, and a comment may
			// sit between the function name and its argument
			if isCSSFunctionArgument(mask, before, span[0], "type(") {
				continue
			}
			value := args[span[0]+1 : span[1]]
			if span[1]-span[0] > 1 && args[span[1]-1] == args[span[0]] {
				value = args[span[0]+1 : span[1]-1]
			}
			if value := decodeCSSEscapes(value); isCrawlableReference(value) {
				urls = append(urls, value)
			}
		}
	}
	return urls
}

// cssPrecedingTokens returns, for every position of css, the index of the last
// non-space byte before it, or -1 when there is none.
func cssPrecedingTokens(css string) []int {
	before := make([]int, len(css)+1)
	last := -1
	for i := 0; i < len(css); i++ {
		before[i] = last
		if strings.IndexByte(" \t\n\r\f", css[i]) < 0 {
			last = i
		}
	}
	before[len(css)] = last
	return before
}

// isCSSFunctionArgument reports whether the token at pos in css is the argument
// of the named CSS function, reading the token before it from the table the
// caller built in one pass.
func isCSSFunctionArgument(css string, before []int, pos int, function string) bool {
	if pos < 0 || pos >= len(before) {
		return false
	}
	end := before[pos] + 1
	if end < len(function) {
		return false
	}
	return strings.EqualFold(css[end-len(function):end], function)
}

// cssParenthesisCloses records the index of the parenthesis that closes each
// opening parenthesis of css, in one pass over the syntax only: a parenthesis
// in a comment, a string or a url token is text, and the close of an opening
// parenthesis that has none in the text is left out.
func cssParenthesisCloses(css string) map[int]int {
	mask := cssSyntaxMask(css)
	closes := make(map[int]int)
	var open []int
	for i := 0; i < len(mask); i++ {
		switch mask[i] {
		case '(':
			open = append(open, i)
		case ')':
			if n := len(open); n > 0 {
				closes[open[n-1]] = i
				open = open[:n-1]
			}
		}
	}
	return closes
}

// isCrawlableReference filters values that are not a URL to request
func isCrawlableReference(value string) bool {
	if value == "" || strings.HasPrefix(value, "#") {
		return false
	}
	lower := strings.ToLower(value)
	for _, scheme := range []string{"data:", "javascript:", "about:", "blob:", "mailto:", "tel:"} {
		if strings.HasPrefix(lower, scheme) {
			return false
		}
	}
	return true
}

// bodyCSSURLParser parses url(...) and @import references in style elements
// and style attributes
func bodyCSSURLParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("style").Each(func(i int, item *goquery.Selection) {
		for _, value := range cssReferenceURLs(item.Text()) {
			navigationRequests = append(navigationRequests, newDocumentRequest(value, "style", "url", resp))
		}
	})
	resp.Reader.Find("[style]").Each(func(i int, item *goquery.Selection) {
		style, _ := item.Attr("style")
		for _, value := range cssReferenceURLs(style) {
			navigationRequests = append(navigationRequests, newDocumentRequest(value, goquery.NodeName(item), "style", resp))
		}
	})
	return
}

// commentSpans returns the [start, end) spans of the JavaScript comments in
// src, looking past string literals so "//" inside 'http://x' is not read as
// a comment. Regex literals are not told apart from division; a // or /*
// sequence one of them holds is treated as a comment, which inline handlers
// do not carry in practice.
func commentSpans(src string) [][2]int {
	var spans [][2]int
	prev := 0                    // last significant byte outside strings, comments and regexes
	wordStart, wordEnd := -1, -1 // the identifier run prev sits in, or -1
	for i := 0; i < len(src); {
		switch c := src[i]; {
		case c == '"', c == '\'', c == '`':
			quote := c
			i++
			for i < len(src) && src[i] != quote {
				if src[i] == '\\' {
					i++
				}
				i++
			}
			i++
			prev, wordStart = int(quote), -1
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			end := strings.IndexAny(src[i:], "\r\n\u2028\u2029")
			if end < 0 {
				spans = append(spans, [2]int{i, len(src)})
				return spans
			}
			spans = append(spans, [2]int{i, i + end})
			i += end
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				spans = append(spans, [2]int{i, len(src)})
				return spans
			}
			spans = append(spans, [2]int{i, i + 2 + end + 2})
			i += 2 + end + 2
		case c == '/' && regexPosition(src, prev, wordStart, wordEnd):
			i = scanRegex(src, i)
			prev, wordStart = '/', -1
		default:
			switch {
			case isWordByte(c):
				if wordStart < 0 {
					wordStart = i
				}
				wordEnd = i + 1
				prev = int(c)
			case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f':
				// whitespace: the previous token still decides
			default:
				prev, wordStart = int(c), -1
			}
			i++
		}
	}
	return spans
}

// jsExpressionStarters are the keywords after which a "/" opens a regex
// literal rather than dividing
var jsExpressionStarters = map[string]bool{
	"return": true, "typeof": true, "instanceof": true, "in": true,
	"of": true, "new": true, "delete": true, "void": true, "do": true,
	"else": true, "case": true, "yield": true, "await": true,
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$'
}

// regexPosition reports whether a "/" opens a regex literal: it does unless
// the previous significant token is a value (an identifier that is not one
// of the expression keywords, a number, or a closing ) ] or quote)
func regexPosition(src string, prev, wordStart, wordEnd int) bool {
	if prev == 0 {
		return true
	}
	if isWordByte(byte(prev)) {
		return jsExpressionStarters[src[wordStart:wordEnd]]
	}
	return prev != ')' && prev != ']' && prev != '"' && prev != '\'' && prev != '`'
}

// scanRegex consumes the regex literal that starts at src[start] == "/",
// looking past escapes and character classes, and returns the index past
// the closing delimiter and its flags
func scanRegex(src string, start int) int {
	i := start + 1
	inClass := false
	for i < len(src) {
		switch src[i] {
		case '\\':
			i += 2
			continue
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				i++
				for i < len(src) && src[i] >= 'a' && src[i] <= 'z' {
					i++
				}
				return i
			}
		}
		i++
	}
	return len(src)
}

// bodyEventHandlerParser parses the navigations inline event handlers make,
// such as onclick="location.href='/next'"
func bodyEventHandlerParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("*").Each(func(i int, item *goquery.Selection) {
		for _, attribute := range item.Nodes[0].Attr {
			if len(attribute.Key) < 3 || !strings.HasPrefix(attribute.Key, "on") {
				continue
			}
			// commented-out code is not a navigation. The spans are computed
			// once per attribute and walked with a forward cursor, so a flood
			// of matches and comments stays linear. The check runs against the
			// navigation token's own position: the regex's leading boundary
			// char can sit inside a comment while the navigation starts right
			// after it ("/* c */location='/x'").
			spans := commentSpans(attribute.Val)
			span := 0
			for _, loc := range handlerNavigationRegex.FindAllStringSubmatchIndex(attribute.Val, -1) {
				pos := loc[0]
				if attribute.Val[pos] != 'l' && attribute.Val[pos] != 'w' {
					pos++
				}
				for span < len(spans) && spans[span][1] <= pos {
					span++
				}
				if span < len(spans) && spans[span][0] <= pos {
					continue
				}
				// a literal followed by + . [ ( or similar is only the start of a
				// longer expression, and the part captured is not the URL
				if !endsExpression(attribute.Val[loc[1]:]) {
					continue
				}
				match := make([]string, len(loc)/2)
				for g := range match {
					if loc[2*g] >= 0 {
						match[g] = attribute.Val[loc[2*g]:loc[2*g+1]]
					}
				}
				if value := strings.TrimSpace(decodeJSEscapes(firstSubmatch(match))); isCrawlableReference(value) {
					navigationRequests = append(navigationRequests, newDocumentRequest(value, goquery.NodeName(item), attribute.Key, resp))
				}
			}
		}
	})
	return
}

// socialMetaProperties are the meta properties whose content is a URL
var socialMetaProperties = map[string]struct{}{
	"og:url": {}, "og:image": {}, "og:image:url": {}, "og:image:secure_url": {},
	"og:video": {}, "og:video:url": {}, "og:video:secure_url": {},
	"og:audio": {}, "og:audio:url": {}, "og:audio:secure_url": {},
	"twitter:image": {}, "twitter:image:src": {}, "twitter:player": {}, "twitter:url": {},
}

// bodySocialMetaParser parses the URLs of Open Graph and Twitter card meta
// tags. Both property and name are used in the wild.
func bodySocialMetaParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("meta[content]").Each(func(i int, item *goquery.Selection) {
		key := ""
		for _, attribute := range []string{"property", "name"} {
			value, _ := item.Attr(attribute)
			value = strings.ToLower(strings.TrimSpace(value))
			if _, ok := socialMetaProperties[value]; ok {
				key = value
				break
			}
		}
		if key == "" {
			return
		}
		content, _ := item.Attr("content")
		if content = strings.TrimSpace(content); isCrawlableReference(content) {
			navigationRequests = append(navigationRequests, newDocumentRequest(content, "meta", key, resp))
		}
	})
	return
}
