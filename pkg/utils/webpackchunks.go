package utils

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	// the whole right-hand side of <runtime>.p = ... must be one literal, not "x"+window.prefix;
	// a line break alone does not end it, as the next line may go on with +
	webpackPublicPathLiteralRegex = regexp.MustCompile(`^\s*(?:"([^"\\]*)"|'([^'\\]*)')\s*(?:[,;})]|$)`)
)

const (
	// maxChunkHeaderScanBytes bounds cumulative whitespace and arrow-block
	// comment scanning across all .u candidates in one response so repeated
	// candidates cannot rescan a large body.
	maxChunkHeaderScanBytes = 32 * 1024
	// maxChunkBlockScanBytes caps arrow-block header scanning for a single
	// candidate at the cumulative header budget so a valid header with many
	// short comment lines still parses.
	maxChunkBlockScanBytes = maxChunkHeaderScanBytes
)

// WebpackChunks returns the lazy chunk files a webpack 5 runtime can load,
// built from its chunk filename function, and the publicPath they resolve
// against. ok is false when the runtime sets no publicPath or computes it
// at run time, so only the files themselves can be trusted.
func WebpackChunks(body string) (files []string, publicPath string, ok bool) {
	var emptyRuntimes []string
	var seenEmpty map[string]bool
	totalNodes := 0
	wsBudget := maxChunkHeaderScanBytes
	commentBudget := maxChunkHeaderScanBytes
	const maxTotalNodes = maxChunkExprNodes * 16

	for off := 0; off < len(body) && totalNodes < maxTotalNodes; {
		idx := strings.Index(body[off:], ".u")
		if idx < 0 {
			break
		}
		dot := off + idx
		off = dot + 2
		if dot == 0 || dot+2 >= len(body) {
			continue
		}
		if next := body[dot+2]; next != '=' && !isASCIISpace(next) {
			continue
		}
		start := dot
		for start > 0 && isJSIdentPart(body[start-1]) {
			start--
		}
		for start < dot && !isJSIdentStart(body[start]) {
			start++
		}
		if start == dot {
			continue
		}
		runtime := body[start:dot]

		rhs := body[dot+2:]
		param, exprOffset, isBlock, matched := parseWebpackChunkRHS(rhs, &wsBudget, &commentBudget)
		if !matched {
			continue
		}
		// a function body ends at ; or }, where a comma is the comma operator;
		// an arrow body also ends at the comma of the property list around it
		terminators := ";}"
		if !isBlock {
			terminators = ",;})"
		}
		exprSrc := rhs[exprOffset:]
		off = dot + 2 + exprOffset

		p := &chunkExprParser{src: exprSrc, param: param, terminators: terminators}
		expr := p.or()
		totalNodes += p.nodes
		// a prefix of a longer expression, such as a ternary, is not the filename
		if p.failed || expr == nil || !p.atEnd() {
			continue
		}
		ids := map[string]bool{}
		expr.collectIDs(ids)
		sorted := make([]string, 0, len(ids))
		for id := range ids {
			sorted = append(sorted, id)
		}
		sort.Strings(sorted)
		var candFiles []string
		for _, id := range sorted {
			if name, valid := expr.eval(id); valid && name != "" {
				candFiles = append(candFiles, name)
			}
		}
		if len(candFiles) > 0 {
			candPath, candOK := webpackPublicPath(body, runtime)
			return candFiles, candPath, candOK
		}
		if seenEmpty == nil {
			seenEmpty = map[string]bool{}
		}
		if !seenEmpty[runtime] {
			seenEmpty[runtime] = true
			emptyRuntimes = append(emptyRuntimes, runtime)
		}
	}

	if len(emptyRuntimes) == 0 {
		return nil, "", false
	}
	paths := indexWebpackPublicPaths(body, seenEmpty)
	for _, runtime := range emptyRuntimes {
		if entry := paths[runtime]; entry.seen && !entry.invalid {
			return nil, entry.value, true
		}
	}
	return nil, "", false
}

type publicPathEntry struct {
	value   string
	seen    bool
	invalid bool
}

func webpackPublicPath(body, runtime string) (string, bool) {
	paths := indexWebpackPublicPaths(body, map[string]bool{runtime: true})
	entry := paths[runtime]
	if !entry.seen || entry.invalid {
		return "", false
	}
	return entry.value, true
}

func indexWebpackPublicPaths(body string, wanted map[string]bool) map[string]publicPathEntry {
	// any assignment that is not a plain string, such as one read from a
	// global at run time, makes the literal unreliable
	results := make(map[string]publicPathEntry, len(wanted))
	for off := 0; off < len(body); {
		idx := strings.Index(body[off:], ".p")
		if idx < 0 {
			break
		}
		dot := off + idx
		off = dot + 2

		// Require <ident>.p = <rhs> (not == or property chain foo.<ident>.p).
		p := dot + 2
		for p < len(body) && isASCIISpace(body[p]) {
			p++
		}
		if p >= len(body) || body[p] != '=' {
			continue
		}
		if p+1 < len(body) && body[p+1] == '=' {
			continue
		}

		start := dot
		for start > 0 && isJSIdentPart(body[start-1]) {
			start--
		}
		if start == dot || !isJSIdentStart(body[start]) {
			continue
		}
		if start > 0 && (body[start-1] == '.' || isJSIdentPart(body[start-1])) {
			continue
		}

		ident := body[start:dot]
		if !wanted[ident] {
			continue
		}
		entry := results[ident]
		entry.seen = true
		if !entry.invalid {
			match := webpackPublicPathLiteralRegex.FindStringSubmatch(body[p+1:])
			if match == nil {
				entry.invalid = true
				entry.value = ""
			} else {
				entry.value = match[1] + match[2]
			}
		}
		results[ident] = entry
	}
	return results
}

func isASCIISpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v'
}

func isJSIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'
}

func isJSIdentPart(c byte) bool {
	return isJSIdentStart(c) || (c >= '0' && c <= '9')
}

// parseWebpackChunkRHS matches the right-hand side of `<runtime>.u = ...` in
// both `function(e){return ...}` and arrow `(e) => ...` / `(e) => { // ...\n return ... }`
// forms while enforcing cumulative budgets on header whitespace and comment scans.
func parseWebpackChunkRHS(rhs string, wsBudget, commentBudget *int) (param string, exprOffset int, isBlock bool, ok bool) {
	p, ok := skipHeaderSpace(rhs, 0, wsBudget, maxChunkBlockScanBytes)
	if !ok || p >= len(rhs) || rhs[p] != '=' {
		return "", 0, false, false
	}
	p++
	if p < len(rhs) && rhs[p] == '=' {
		return "", 0, false, false
	}
	p, ok = skipHeaderSpace(rhs, p, wsBudget, maxChunkBlockScanBytes)
	if !ok || p >= len(rhs) {
		return "", 0, false, false
	}

	// function(param) { return <expr>
	if strings.HasPrefix(rhs[p:], "function") && (p+8 >= len(rhs) || !isJSIdentPart(rhs[p+8])) {
		p += 8
		p, ok = skipHeaderSpace(rhs, p, wsBudget, maxChunkBlockScanBytes)
		if !ok || p >= len(rhs) || rhs[p] != '(' {
			return "", 0, false, false
		}
		p++
		p, ok = skipHeaderSpace(rhs, p, wsBudget, maxChunkBlockScanBytes)
		if !ok {
			return "", 0, false, false
		}
		param, p, ok = scanJSIdent(rhs, p)
		if !ok {
			return "", 0, false, false
		}
		p, ok = skipHeaderSpace(rhs, p, wsBudget, maxChunkBlockScanBytes)
		if !ok || p >= len(rhs) || rhs[p] != ')' {
			return "", 0, false, false
		}
		p++
		p, ok = skipHeaderSpace(rhs, p, wsBudget, maxChunkBlockScanBytes)
		if !ok || p >= len(rhs) || rhs[p] != '{' {
			return "", 0, false, false
		}
		p++
		p, ok = skipHeaderSpace(rhs, p, wsBudget, maxChunkBlockScanBytes)
		if !ok || !strings.HasPrefix(rhs[p:], "return") || (p+6 < len(rhs) && isJSIdentPart(rhs[p+6])) {
			return "", 0, false, false
		}
		p += 6
		p, ok = skipHeaderSpace(rhs, p, wsBudget, maxChunkBlockScanBytes)
		if !ok {
			return "", 0, false, false
		}
		return param, p, true, true
	}

	// (param) => ... or param => ...
	hasParen := false
	if rhs[p] == '(' {
		hasParen = true
		p++
		p, ok = skipHeaderSpace(rhs, p, wsBudget, maxChunkBlockScanBytes)
		if !ok {
			return "", 0, false, false
		}
	}
	param, p, ok = scanJSIdent(rhs, p)
	if !ok {
		return "", 0, false, false
	}
	p, ok = skipHeaderSpace(rhs, p, wsBudget, maxChunkBlockScanBytes)
	if !ok {
		return "", 0, false, false
	}
	if hasParen {
		if p >= len(rhs) || rhs[p] != ')' {
			return "", 0, false, false
		}
		p++
		p, ok = skipHeaderSpace(rhs, p, wsBudget, maxChunkBlockScanBytes)
		if !ok {
			return "", 0, false, false
		}
	}
	if !strings.HasPrefix(rhs[p:], "=>") {
		return "", 0, false, false
	}
	p += 2
	p, ok = skipHeaderSpace(rhs, p, wsBudget, maxChunkBlockScanBytes)
	if !ok {
		return "", 0, false, false
	}

	arrowExprPos := p
	if p < len(rhs) && rhs[p] == '{' {
		if blockExprPos, matched := parseArrowBlockReturn(rhs, p, wsBudget, commentBudget); matched {
			return param, blockExprPos, true, true
		}
	}
	return param, arrowExprPos, false, true
}

func parseArrowBlockReturn(rhs string, start int, wsBudget, commentBudget *int) (int, bool) {
	p := start + 1 // skip '{'
	scanned := 1
	for {
		rem := maxChunkBlockScanBytes - scanned
		if rem <= 0 {
			return 0, false
		}
		next, ok := skipHeaderSpace(rhs, p, wsBudget, rem)
		if !ok {
			return 0, false
		}
		scanned += next - p
		p = next

		if p+1 < len(rhs) && rhs[p] == '/' && rhs[p+1] == '/' {
			allowed := min(*commentBudget, maxChunkBlockScanBytes-scanned)
			if allowed <= 0 {
				return 0, false
			}
			windowEnd := min(len(rhs), p+allowed)
			nl := strings.IndexByte(rhs[p:windowEnd], '\n')
			if nl < 0 {
				*commentBudget -= windowEnd - p
				return 0, false
			}
			step := nl + 1
			*commentBudget -= step
			scanned += step
			p += step
			continue
		}
		break
	}

	if !strings.HasPrefix(rhs[p:], "return") || (p+6 < len(rhs) && isJSIdentPart(rhs[p+6])) {
		return 0, false
	}
	p += 6
	rem := maxChunkBlockScanBytes - scanned
	if rem <= 0 {
		return 0, false
	}
	p, ok := skipHeaderSpace(rhs, p, wsBudget, rem)
	if !ok {
		return 0, false
	}
	return p, true
}

func skipHeaderSpace(s string, pos int, budget *int, maxStep int) (int, bool) {
	limit := min(len(s), pos+min(*budget, maxStep))
	p := pos
	for p < limit && isASCIISpace(s[p]) {
		p++
	}
	*budget -= p - pos
	if p < len(s) && isASCIISpace(s[p]) {
		return p, false
	}
	return p, true
}

func scanJSIdent(s string, pos int) (string, int, bool) {
	if pos >= len(s) || !isJSIdentStart(s[pos]) {
		return "", pos, false
	}
	limit := min(len(s), pos+256)
	end := pos + 1
	for end < limit && isJSIdentPart(s[end]) {
		end++
	}
	if end < len(s) && isJSIdentPart(s[end]) {
		return "", pos, false
	}
	return s[pos:end], end, true
}

// chunkExpr is one node of the filename expression: a string literal, the
// chunk id parameter, a lookup in an object literal, or a + or || of nodes.
type chunkExpr struct {
	kind        byte // 's' literal, 'p' param, 'o' object, 'm' object lookup, '+' concat, '|' or
	value       string
	table       map[string]string
	left, right *chunkExpr
}

func (e *chunkExpr) eval(id string) (string, bool) {
	switch e.kind {
	case 's':
		return e.value, true
	case 'p':
		return id, true
	case 'm':
		v, ok := e.table[id]
		return v, ok
	case '+':
		l, ok := e.left.eval(id)
		if !ok {
			return "", false
		}
		r, ok := e.right.eval(id)
		return l + r, ok
	case '|':
		if l, ok := e.left.eval(id); ok && l != "" {
			return l, true
		}
		return e.right.eval(id)
	}
	return "", false
}

func (e *chunkExpr) collectIDs(ids map[string]bool) {
	if e == nil {
		return
	}
	for id := range e.table {
		ids[id] = true
	}
	e.left.collectIDs(ids)
	e.right.collectIDs(ids)
}

// chunkExprParser reads only the shapes webpack emits for chunk filenames
// and fails on anything else, so a runtime it does not know yields nothing.
type chunkExprParser struct {
	terminators string
	src         string
	pos         int
	param       string
	failed      bool
	nodes       int
	ids         int
}

// maxChunkExprNodes is far above the handful of nodes a webpack filename
// expression has; the cap stops a hostile script from nesting ( past the stack
// limit or growing a + chain that eval copies for every chunk id.
// Chunk ids and string literals are bounded too, as one map can hold many ids.
const (
	maxChunkExprNodes = 64
	maxChunkExprIDs   = 4096
	maxChunkStringLen = 256
)

func (p *chunkExprParser) skipSpace() {
	for p.pos < len(p.src) && strings.ContainsRune(" \t\r\n", rune(p.src[p.pos])) {
		p.pos++
	}
}

func (p *chunkExprParser) consume(token string) bool {
	p.skipSpace()
	if strings.HasPrefix(p.src[p.pos:], token) {
		p.pos += len(token)
		return true
	}
	return false
}

// atEnd reports whether the expression ends here, as it does before the
// separator or brace that follows a function body or an arrow.
func (p *chunkExprParser) atEnd() bool {
	p.skipSpace()
	return p.pos >= len(p.src) || strings.ContainsRune(p.terminators, rune(p.src[p.pos]))
}

func (p *chunkExprParser) or() *chunkExpr {
	left := p.concat()
	for !p.failed && p.consume("||") {
		left = &chunkExpr{kind: '|', left: left, right: p.concat()}
	}
	return left
}

func (p *chunkExprParser) concat() *chunkExpr {
	left := p.primary()
	for !p.failed && p.consume("+") {
		left = &chunkExpr{kind: '+', left: left, right: p.primary()}
	}
	return left
}

func (p *chunkExprParser) primary() *chunkExpr {
	if p.nodes++; p.nodes > maxChunkExprNodes {
		p.failed = true
		return nil
	}
	p.skipSpace()
	if p.pos >= len(p.src) {
		p.failed = true
		return nil
	}
	var node *chunkExpr
	switch c := p.src[p.pos]; {
	case c == '"' || c == '\'':
		s, ok := p.stringLiteral()
		if !ok {
			p.failed = true
			return nil
		}
		node = &chunkExpr{kind: 's', value: s}
	case c == '(':
		p.pos++
		node = p.or()
		if !p.consume(")") {
			p.failed = true
			return nil
		}
	case c == '{':
		table, ok := p.objectLiteral()
		if !ok {
			p.failed = true
			return nil
		}
		node = &chunkExpr{kind: 'o', table: table}
	case strings.HasPrefix(p.src[p.pos:], p.param):
		p.pos += len(p.param)
		node = &chunkExpr{kind: 'p'}
	default:
		p.failed = true
		return nil
	}
	if p.failed || node == nil {
		p.failed = true
		return nil
	}
	// a lookup by the chunk id, as in {...}[e] or ({...})[e]
	if p.consume("[") {
		if node.kind != 'o' || !p.consume(p.param) || !p.consume("]") {
			p.failed = true
			return nil
		}
		node.kind = 'm'
	}
	return node
}

func (p *chunkExprParser) stringLiteral() (string, bool) {
	quote := p.src[p.pos]
	limit := min(len(p.src), p.pos+1+maxChunkStringLen+1)
	end := strings.IndexByte(p.src[p.pos+1:limit], quote)
	if end < 0 {
		return "", false
	}
	raw := p.src[p.pos+1 : p.pos+1+end]
	p.pos += end + 2
	if len(raw) > maxChunkStringLen || strings.ContainsRune(raw, '\\') {
		return "", false
	}
	return raw, true
}

func (p *chunkExprParser) objectLiteral() (map[string]string, bool) {
	p.pos++
	table := map[string]string{}
	for {
		if p.consume("}") {
			return table, true
		}
		p.skipSpace()
		start := p.pos
		keyLimit := min(len(p.src), start+maxChunkStringLen+64)
		for p.pos < keyLimit && p.src[p.pos] != ':' && p.src[p.pos] != '}' {
			p.pos++
		}
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, false
		}
		key := strings.Trim(strings.TrimSpace(p.src[start:p.pos]), `"'`)
		if len(key) > maxChunkStringLen {
			return nil, false
		}
		p.pos++
		p.skipSpace()
		if p.pos >= len(p.src) {
			return nil, false
		}
		var value string
		if c := p.src[p.pos]; c == '"' || c == '\'' {
			s, ok := p.stringLiteral()
			if !ok {
				return nil, false
			}
			value = s
		} else {
			// webpack writes a numeric hash or name as a bare number
			end := p.pos
			for end < len(p.src) && (p.src[end] >= '0' && p.src[end] <= '9') {
				end++
			}
			if end == p.pos {
				return nil, false
			}
			n, _ := strconv.Atoi(p.src[p.pos:end])
			value = strconv.Itoa(n)
			p.pos = end
		}
		table[key] = value
		p.ids++
		if p.ids > maxChunkExprIDs {
			return nil, false
		}
		p.consume(",")
	}
}
