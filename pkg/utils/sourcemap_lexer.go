package utils

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// maxBracketDepth is the number of nested '(' or '{' tracked exactly in
	// each inline bitStack. Deeper brackets still track depth accurately and
	// never allocate heap memory.
	maxBracketDepth = 4096
	// maxTemplateDepth caps nested template/interpolation frames in
	// templateEnd so adversarial inputs with deeply nested templates stay
	// bounded in memory and linear in time.
	maxTemplateDepth = 1024
)

// bitStack is a fixed-size stack of booleans with an overflow depth counter.
// It uses no heap allocations regardless of input nesting depth.
type bitStack struct {
	bits [maxBracketDepth / 64]uint64
	n    int
}

func (s *bitStack) push(v bool) {
	if s.n < maxBracketDepth {
		if v {
			s.bits[s.n/64] |= 1 << (s.n % 64)
		} else {
			s.bits[s.n/64] &^= 1 << (s.n % 64)
		}
	}
	s.n++
}

func (s *bitStack) pop() bool {
	if s.n == 0 {
		return false
	}
	s.n--
	if s.n >= maxBracketDepth {
		return false
	}
	return (s.bits[s.n/64] & (1 << (s.n % 64))) != 0
}

func (s *bitStack) peek() bool {
	if s.n == 0 || s.n > maxBracketDepth {
		return false
	}
	return (s.bits[(s.n-1)/64] & (1 << ((s.n - 1) % 64))) != 0
}

func (s *bitStack) len() int {
	return s.n
}

func (s *bitStack) truncate(n int) {
	if n < s.n {
		s.n = n
	}
}

// jsLexer walks a script once, from left to right, and returns the URL of the
// last sourceMappingURL directive that sits alone on its line in a real // or
// /* */ comment. Strings, template literals and regex literals are skipped, so
// directive-like text inside them is ignored.
//
// The lexer keeps no per-byte tables: its memory is a few flags, two inline
// bit stacks for open brackets, and a depth-capped template stack. Failed
// forward lookups are remembered (see lexMemo), so an unterminated construct
// is never rescanned from a later position and the scan stays linear on
// hostile input.
type jsLexer struct {
	body string

	// regexAllowed tells whether a '/' in code starts a regex literal. It
	// follows the previous significant token in code, tracked as the lexer
	// goes, so comments between that token and the '/' do not matter.
	regexAllowed bool
	// atStmtStart tells whether the next token begins a statement (used to
	// distinguish labeled blocks such as "label: {}" from object literals).
	atStmtStart bool
	// labelCandidate tells whether the previous significant token was an
	// identifier at a statement boundary, so a following ':' is a label.
	labelCandidate bool
	// prevWord is the identifier or keyword that ended at prevWordEnd, when
	// the previous significant token is a word.
	prevWord    string
	prevWordEnd int
	// lastSig is the last significant byte of code, or 'h' for the ')' of a
	// control header, used to tell object literals from blocks.
	lastSig byte
	// parenCtrl[d] tells whether the '(' open at depth d follows if, while,
	// for or with, so that a '/' after its ')' starts a regex.
	parenCtrl bitStack
	// braceObject[d] tells whether the '{' open at depth d starts an object
	// literal, which is a value, rather than a block.
	braceObject bitStack
	// exprDepth counts the '(' and '[' opened since the last statement
	// boundary, to tell object literals from blocks.
	exprDepth int

	memo lexMemo
}

// lexMemo remembers failed forward lookups.
type lexMemo struct {
	noBlockClose bool // the script holds no "*/" at all
	dqLine       int  // fail limit up to which '"' strings do not close, or -1
	sqLine       int  // fail limit up to which ''' strings do not close, or -1
	reLine       int  // fail limit up to which regex literals do not close, or -1
	tmplFail     int  // positions >= tmplFail start no closed template, or -1
}

func newJSLexer(body string) *jsLexer {
	return &jsLexer{
		body:         body,
		regexAllowed: true,
		atStmtStart:  true,
		prevWordEnd:  -1,
		memo:         lexMemo{dqLine: -1, sqLine: -1, reLine: -1, tmplFail: -1},
	}
}

func isSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

func isIdentStartRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.Is(unicode.Nl, r)
}

func isIdentContinueRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) ||
		unicode.Is(unicode.Pc, r) || unicode.Is(unicode.Nl, r) ||
		r == '\u200c' || r == '\u200d'
}

// lastDirective returns the URL of the last directive in a real comment.
func (l *jsLexer) lastDirective() string {
	body := l.body
	n := len(body)
	last := ""
	for i := 0; i < n; {
		c := body[i]
		switch {
		case c == '"' || c == '\'':
			if e := l.stringEnd(i); e > i {
				i = e
				l.value(c)
				continue
			}
			l.operator(c)
		case c == 0x60:
			if e := l.templateEnd(i); e > i {
				i = e
				l.value(c)
				continue
			}
			l.operator(c)
		case c == '/':
			next, url, ok, handled := l.slash(i)
			if handled {
				if ok {
					last = url
				}
				i = next
				continue
			}
			l.operator(c)
		case c == '(' || c == '[':
			if c == '(' {
				l.parenCtrl.push(l.controlParen())
			}
			l.exprDepth++
			l.operator(c)
		case c == ')':
			ctrl := l.parenCtrl.pop()
			if l.exprDepth > 0 {
				l.exprDepth--
			}
			// after the ')' of a control header a regex may start; after a
			// call or a grouping it divides
			l.regexAllowed = ctrl
			l.lastSig = ')'
			if ctrl {
				l.lastSig = 'h'
			}
			l.atStmtStart = ctrl
			l.labelCandidate = false
		case c == ']':
			if l.exprDepth > 0 {
				l.exprDepth--
			}
			l.value(c)
		case c == '{':
			obj := l.objectBrace()
			l.braceObject.push(obj)
			l.exprDepth = 0
			l.operator(c)
			l.atStmtStart = !obj
		case c == '}':
			object := l.braceObject.pop()
			l.exprDepth = 0
			// a block is followed by a statement, an object literal is a value
			l.regexAllowed = !object
			l.lastSig = '}'
			if object {
				l.lastSig = 'o'
			}
			l.atStmtStart = !object
			l.labelCandidate = false
		case c == ':':
			if l.labelCandidate {
				// Label colon (or 'default:'): the following statement starts a
				// block, not an object literal.
				l.labelCandidate = false
				l.atStmtStart = true
				l.regexAllowed = true
				l.lastSig = ';'
			} else {
				l.operator(c)
			}
		case c == ';':
			l.exprDepth = 0
			l.operator(c)
			l.atStmtStart = true
		case c == '+' || c == '-':
			if i+1 < n && body[i+1] == c {
				// ++ and -- keep the previous token's role
				l.atStmtStart = false
				l.labelCandidate = false
				i += 2
				continue
			}
			l.operator(c)
		case c >= '0' && c <= '9':
			i = l.scanNumber(i)
			continue
		case isIdentByte(c):
			i = l.scanIdent(i)
			continue
		case c >= 0x80:
			i = l.scanNonASCII(i)
			continue
		case isSpaceByte(c):
			if (c == '\n' || c == '\r') && l.exprDepth == 0 && !l.braceObject.peek() && !l.regexAllowed {
				l.atStmtStart = true
			}
			i++
			continue
		default:
			l.operator(c)
		}
		i++
	}
	return last
}

// scanNumber consumes a numeric literal starting at digit i, including a
// trailing decimal point (such as "1.") and exponent sign, so a following '/'
// is recognized as division.
func (l *jsLexer) scanNumber(i int) int {
	body := l.body
	n := len(body)
	j := i
	for j < n && isIdentByte(body[j]) {
		j++
	}
	// Decimal fraction or trailing decimal point (e.g. 1. / 2, 1.5, 1.e+3).
	if j < n && body[j] == '.' {
		j++
		for j < n && isIdentByte(body[j]) {
			j++
		}
	}
	// Exponent sign (e.g. 1e+2, 1.e-3).
	if j > i && j+1 < n && (body[j] == '+' || body[j] == '-') &&
		(body[j-1] == 'e' || body[j-1] == 'E') && body[j+1] >= '0' && body[j+1] <= '9' {
		j++
		for j < n && isIdentByte(body[j]) {
			j++
		}
	}
	l.regexAllowed = false
	l.prevWord, l.prevWordEnd = "", -1
	l.lastSig = 'n'
	l.atStmtStart = false
	l.labelCandidate = false
	return j
}

// scanIdent consumes an identifier or keyword starting at ASCII byte i
// (including any trailing non-ASCII identifier characters).
func (l *jsLexer) scanIdent(i int) int {
	body := l.body
	n := len(body)
	j := i
	asciiOnly := true
	for j < n {
		b := body[j]
		if b < 0x80 {
			if !isIdentByte(b) {
				break
			}
			j++
			continue
		}
		r, size := utf8.DecodeRuneInString(body[j:])
		if !isIdentContinueRune(r) {
			break
		}
		asciiOnly = false
		j += size
	}
	if l.lastSig == '.' {
		// Property access ('.' or '?.'): reserved words are property names
		// here, never statement or expression keywords.
		l.regexAllowed = false
		l.prevWord, l.prevWordEnd = "", -1
		l.lastSig = 'p'
		l.atStmtStart = false
		l.labelCandidate = false
		return j
	}
	if !asciiOnly {
		l.regexAllowed = false
		l.prevWord, l.prevWordEnd = "", -1
		l.lastSig = 'w'
		l.labelCandidate = l.atStmtStart
		l.atStmtStart = false
		return j
	}
	word := body[i:j]
	_, keyword := regexKeywords[word]
	l.regexAllowed = keyword
	l.prevWord, l.prevWordEnd = word, j
	l.lastSig = 'w'
	switch word {
	case "else", "do", "try", "finally":
		l.atStmtStart = true
		l.labelCandidate = false
	default:
		l.labelCandidate = l.atStmtStart && !keyword
		l.atStmtStart = false
	}
	return j
}

// scanNonASCII handles a non-ASCII UTF-8 sequence starting at i.
func (l *jsLexer) scanNonASCII(i int) int {
	body := l.body
	n := len(body)
	r, size := utf8.DecodeRuneInString(body[i:])
	if unicode.IsSpace(r) || r == '\ufeff' {
		if (r == '\u2028' || r == '\u2029') && l.exprDepth == 0 && !l.braceObject.peek() && !l.regexAllowed {
			l.atStmtStart = true
		}
		return i + size
	}
	if isIdentStartRune(r) {
		j := i + size
		for j < n {
			b := body[j]
			if b < 0x80 {
				if !isIdentByte(b) {
					break
				}
				j++
				continue
			}
			nr, nsize := utf8.DecodeRuneInString(body[j:])
			if !isIdentContinueRune(nr) {
				break
			}
			j += nsize
		}
		if l.lastSig == '.' {
			l.regexAllowed = false
			l.prevWord, l.prevWordEnd = "", -1
			l.lastSig = 'p'
			l.atStmtStart = false
			l.labelCandidate = false
			return j
		}
		l.regexAllowed = false
		l.prevWord, l.prevWordEnd = "", -1
		l.lastSig = 'w'
		l.labelCandidate = l.atStmtStart
		l.atStmtStart = false
		return j
	}
	l.operator(0)
	return i + size
}

func (l *jsLexer) value(c byte) {
	l.regexAllowed = false
	l.lastSig = c
	l.atStmtStart = false
	l.labelCandidate = false
}

func (l *jsLexer) operator(c byte) {
	l.regexAllowed = true
	l.lastSig = c
	l.atStmtStart = false
	l.labelCandidate = false
}

func (l *jsLexer) prevWordIs(end int, words ...string) bool {
	if l.prevWordEnd != end {
		return false
	}
	for _, w := range words {
		if l.prevWord == w {
			return true
		}
	}
	return false
}

// controlParen reports whether the '(' about to be pushed opens the header of
// if, while, for or with.
func (l *jsLexer) controlParen() bool {
	if l.lastSig != 'w' {
		return false
	}
	switch l.prevWord {
	case "if", "while", "for", "with":
		return true
	}
	return false
}

// objectBrace reports whether the '{' about to be pushed starts an object
// literal rather than a block. Inside '(' or '[' it is an object. At a
// statement boundary it is a block, except after an operator or expression
// keyword such as '=', '(', ',', or return.
func (l *jsLexer) objectBrace() bool {
	if l.exprDepth > 0 {
		return true
	}
	switch l.lastSig {
	case 0, ';', '{', '}', 'h':
		return false
	case 'w':
		// a keyword such as else, do, try, finally or a label starts a block;
		// return, typeof and similar are followed by an expression
		if l.prevWordIs(l.prevWordEnd, "return", "typeof", "void", "delete", "throw", "new", "in", "of", "instanceof", "yield", "await", "case") {
			return true
		}
		return false
	}
	if !l.regexAllowed {
		// previous token is a value: a '}' after an object, a string...
		return false
	}
	return true
}

// stringEnd returns the index after the string literal that starts at the
// quote i, or i when it does not close before an unescaped newline or EOF.
func (l *jsLexer) stringEnd(i int) int {
	body := l.body
	q := body[i]
	if (q == '"' && i < l.memo.dqLine) || (q == '\'' && i < l.memo.sqLine) {
		return i
	}
	for j := i + 1; j < len(body); j++ {
		switch body[j] {
		case '\\':
			if strings.HasPrefix(body[j+1:], "\r\n") {
				j++
			}
			j++
		case q:
			return j + 1
		case '\n':
			l.markStringFail(q, j)
			return i
		}
	}
	l.markStringFail(q, len(body))
	return i
}

func (l *jsLexer) markStringFail(q byte, failAt int) {
	if q == '"' {
		l.memo.dqLine = failAt
	} else {
		l.memo.sqLine = failAt
	}
}

// regexEnd returns the index after the regex literal that starts at i, or i
// when it does not close on its line.
func (l *jsLexer) regexEnd(i int) int {
	body := l.body
	if i < l.memo.reLine {
		return i
	}
	inClass := false
	for j := i + 1; j < len(body); j++ {
		switch body[j] {
		case '\\':
			if j+1 < len(body) && body[j+1] != '\n' && body[j+1] != '\r' {
				j++
			}
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '\n', '\r':
			l.memo.reLine = j
			return i
		case '/':
			if !inClass {
				j++
				for j < len(body) && body[j] >= 'a' && body[j] <= 'z' {
					j++
				}
				return j
			}
		}
	}
	l.memo.reLine = len(body)
	return i
}

// blockEnd returns the index after the block comment that starts at i, or i
// when it is not closed.
func (l *jsLexer) blockEnd(i int) int {
	if l.memo.noBlockClose {
		return i
	}
	if end := strings.Index(l.body[i+2:], "*/"); end >= 0 {
		return i + 2 + end + 2
	}
	l.memo.noBlockClose = true
	return i
}

// slash handles a '/' in code at i. handled is false when the '/' is a
// division sign. Otherwise next is the index after the comment or regex
// literal, and ok reports whether the comment is a directive with URL url.
func (l *jsLexer) slash(i int) (next int, url string, ok bool, handled bool) {
	body := l.body
	n := len(body)
	if i+1 < n && body[i+1] == '/' {
		if isURLScheme(body[:i]) && urlFollows(body, i+2) {
			return i, "", false, false
		}
		end := n
		if nl := strings.IndexByte(body[i:], '\n'); nl >= 0 {
			end = i + nl
		}
		url, ok = l.directiveURL(i, end, false)
		// a line comment ends the line; keep the previous token's role, as a
		// comment is not a token.
		return end, url, ok, true
	}
	if i+1 < n && body[i+1] == '*' {
		end := l.blockEnd(i)
		if end == i {
			// an unterminated block comment is not a comment
			return i, "", false, false
		}
		url, ok = l.directiveURL(i, end, true)
		return end, url, ok, true
	}
	if l.regexAllowed {
		if end := l.regexEnd(i); end > i {
			l.value('/')
			return end, "", false, true
		}
	}
	return i, "", false, false
}

// directiveURL reports whether the comment body[start:end] is a
// sourceMappingURL directive alone on its line, and returns its URL.
func (l *jsLexer) directiveURL(start, end int, block bool) (string, bool) {
	body := l.body
	for j := start - 1; j >= 0; j-- {
		c := body[j]
		if c == '\n' || c == '\r' {
			break
		}
		if c != ' ' && c != '\t' {
			return "", false
		}
	}
	re := sourceMappingURLLineRegex
	if block {
		re = sourceMappingURLBlockRegex
		for j := end; j < len(body); j++ {
			c := body[j]
			if c == '\n' || c == '\r' {
				break
			}
			if c != ' ' && c != '\t' {
				return "", false
			}
		}
	}
	m := re.FindStringSubmatch(strings.TrimRight(body[start:end], " \t\r"))
	if m == nil {
		return "", false
	}
	return m[1], true
}

// templateEnd returns the index after the template literal that starts at the
// backtick i, or i when it is not closed or exceeds maxTemplateDepth. The scan
// is iterative, with an explicit depth-capped stack of open templates and
// interpolations, so deeply nested templates cannot overflow the call stack or
// allocate unbounded memory.
func (l *jsLexer) templateEnd(i int) int {
	if l.memo.tmplFail >= 0 && i >= l.memo.tmplFail {
		return i
	}
	saved := l.saveFrame(interpFrame{
		parenBase: l.parenCtrl.len(),
		braceBase: l.braceObject.len(),
	}, l)
	defer func() {
		l.parenCtrl.truncate(saved.parenBase)
		l.braceObject.truncate(saved.braceBase)
		l.frameLexer(saved)
	}()

	body := l.body
	n := len(body)
	var stackBuf [16]interpFrame
	stack := append(stackBuf[:0], interpFrame{})
	j := i + 1
	for j < n {
		top := len(stack) - 1
		if !stack[top].interp {
			switch body[j] {
			case 0x5c:
				j += 2
				continue
			case 0x60:
				stack = stack[:top]
				if top == 0 {
					return j + 1
				}
				// The closed nested template is a value in the enclosing
				// interpolation frame, so a following '/' divides.
				stack[top-1].regexAllowed = false
				stack[top-1].lastSig = 0x60
				j++
				continue
			case '$':
				if j+1 < n && body[j+1] == '{' {
					if len(stack) >= maxTemplateDepth {
						l.memo.tmplFail = i
						return i
					}
					stack = append(stack, interpFrame{
						interp: true, depth: 1,
						regexAllowed: true, prevWordEnd: -1,
						parenBase: l.parenCtrl.len(), braceBase: l.braceObject.len(),
					})
					j += 2
					continue
				}
			}
			j++
			continue
		}
		c := body[j]
		if c == '{' {
			stack[top].depth++
			stack[top].regexAllowed = true
			stack[top].lastSig = '{'
			j++
			continue
		}
		if c == '}' {
			stack[top].depth--
			if stack[top].depth == 0 {
				l.parenCtrl.truncate(stack[top].parenBase)
				l.braceObject.truncate(stack[top].braceBase)
				stack = stack[:top]
				j++
				continue
			}
			stack[top].regexAllowed = true
			stack[top].lastSig = '}'
			j++
			continue
		}
		if c == 0x60 {
			if len(stack) >= maxTemplateDepth {
				l.memo.tmplFail = i
				return i
			}
			stack = append(stack, interpFrame{})
			j++
			continue
		}
		sub := l.frameLexer(stack[top])
		next, _ := sub.stepInterp(j)
		stack[top] = l.saveFrame(stack[top], sub)
		if next <= j {
			next = j + 1
		}
		j = next
	}
	l.memo.tmplFail = i
	return i
}

// interpFrame is one open template (interp false) or interpolation (interp
// true) of an iterative template scan.
type interpFrame struct {
	interp         bool
	regexAllowed   bool
	atStmtStart    bool
	labelCandidate bool
	lastSig        byte
	depth          int
	prevWord       string
	prevWordEnd    int
	exprDepth      int
	parenBase      int
	braceBase      int
}

// frameLexer loads the token state of an interpolation frame into l, which
// shares the memo and the bracket stacks.
func (l *jsLexer) frameLexer(f interpFrame) *jsLexer {
	l.regexAllowed = f.regexAllowed
	l.atStmtStart = f.atStmtStart
	l.labelCandidate = f.labelCandidate
	l.prevWord = f.prevWord
	l.prevWordEnd = f.prevWordEnd
	l.lastSig = f.lastSig
	l.exprDepth = f.exprDepth
	return l
}

func (l *jsLexer) saveFrame(f interpFrame, sub *jsLexer) interpFrame {
	f.regexAllowed = sub.regexAllowed
	f.atStmtStart = sub.atStmtStart
	f.labelCandidate = sub.labelCandidate
	f.prevWord = sub.prevWord
	f.prevWordEnd = sub.prevWordEnd
	f.lastSig = sub.lastSig
	f.exprDepth = sub.exprDepth
	return f
}

// stepInterp advances one token of an interpolation expression and returns
// the next index. Backticks, braces and the closing brace are handled by the
// caller.
func (l *jsLexer) stepInterp(i int) (int, bool) {
	body := l.body
	c := body[i]
	switch {
	case c == '"' || c == 0x27:
		if e := l.stringEnd(i); e > i {
			l.value(c)
			return e, false
		}
		l.operator(c)
	case c == '/':
		if next, _, _, handled := l.slash(i); handled {
			return next, false
		}
		l.operator(c)
	case c == '(' || c == '[':
		if c == '(' {
			l.parenCtrl.push(l.controlParen())
		}
		l.exprDepth++
		l.operator(c)
	case c == ')':
		ctrl := l.parenCtrl.pop()
		if l.exprDepth > 0 {
			l.exprDepth--
		}
		l.regexAllowed = ctrl
		l.lastSig = ')'
		if ctrl {
			l.lastSig = 'h'
		}
	case c == ']':
		if l.exprDepth > 0 {
			l.exprDepth--
		}
		l.value(c)
	case c >= '0' && c <= '9':
		return l.scanNumber(i), false
	case isIdentByte(c):
		return l.scanIdent(i), false
	case c >= 0x80:
		return l.scanNonASCII(i), false
	case isSpaceByte(c):
		return i + 1, false
	default:
		l.operator(c)
	}
	return i + 1, false
}
