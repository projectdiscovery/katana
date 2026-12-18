package utils

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var (
	// the chunk filename function webpack 5 emits as __webpack_require__.u,
	// in its function and arrow forms
	webpackChunkFilenameRegex = regexp.MustCompile(`([A-Za-z_$][\w$]*)\.u\s*=\s*(?:function\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{\s*return\s*|\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>\s*(\{\s*(?://[^\n]*\n\s*)*return\b\s*)?)`)
	// the whole right-hand side of <runtime>.p = ... must be one literal, not "x"+window.prefix;
	// a line break alone does not end it, as the next line may go on with +
	webpackPublicPathLiteralRegex = regexp.MustCompile(`^\s*(?:"([^"\\]*)"|'([^'\\]*)')\s*(?:[,;})]|$)`)
)

// WebpackChunks returns the lazy chunk files a webpack 5 runtime can load,
// built from its chunk filename function, and the publicPath they resolve
// against. ok is false when the runtime sets no publicPath or computes it
// at run time, so only the files themselves can be trusted.
func WebpackChunks(body string) (files []string, publicPath string, ok bool) {
	locs := webpackChunkFilenameRegex.FindAllStringSubmatchIndex(body, -1)
	if len(locs) == 0 {
		return nil, "", false
	}

	var fallbackPath string
	var fallbackOK bool
	totalNodes := 0
	const maxTotalNodes = maxChunkExprNodes * 16

	for _, loc := range locs {
		if totalNodes >= maxTotalNodes {
			break
		}
		runtime := body[loc[2]:loc[3]]
		var param string
		if loc[4] >= 0 {
			param = body[loc[4]:loc[5]]
		} else {
			param = body[loc[6]:loc[7]]
		}
		// a function body ends at ; or }, where a comma is the comma operator;
		// an arrow body also ends at the comma of the property list around it
		terminators := ";}"
		if loc[4] < 0 && loc[8] < 0 {
			terminators = ",;})"
		}
		p := &chunkExprParser{src: body[loc[1]:], param: param, terminators: terminators}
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
		candPath, candOK := webpackPublicPath(body, runtime)
		if len(candFiles) > 0 {
			return candFiles, candPath, candOK
		}
		if candOK && !fallbackOK {
			fallbackPath = candPath
			fallbackOK = true
		}
	}
	return nil, fallbackPath, fallbackOK
}

func webpackPublicPath(body, runtime string) (string, bool) {
	// any assignment that is not a plain string, such as one read from a
	// global at run time, makes the literal unreliable
	assignments := regexp.MustCompile(`(?:^|[^\w$.])`+regexp.QuoteMeta(runtime)+`\.p\s*=([^=])`).FindAllStringSubmatchIndex(body, -1)
	var publicPath string
	for _, a := range assignments {
		match := webpackPublicPathLiteralRegex.FindStringSubmatch(body[a[2]:])
		if match == nil {
			return "", false
		}
		publicPath = match[1] + match[2]
	}
	return publicPath, len(assignments) > 0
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
	end := strings.IndexByte(p.src[p.pos+1:], quote)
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
		for p.pos < len(p.src) && p.src[p.pos] != ':' && p.src[p.pos] != '}' {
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
