package utils

import "strings"

// jsScan precomputes, for every position of a script, where the construct
// starting there ends. Every table is filled in one pass, so a lookup is
// constant time and scanning the script stays linear even when constructs
// never close.
type jsScan struct {
	body string

	strEnd   []int32 // index after the string starting at a quote, or -1
	reEnd    []int32 // index after the regex literal starting at '/', or -1
	blockEnd []int32 // index after the block comment starting at i, or -1
	lineEnd  []int32 // index of the '\n' ending the line comment at i, or len
	tmplEnd  []int32 // index of the backtick closing template content at p, or -1
	interp   []int32 // index of the '}' closing interpolation expression at p, or -1

	regexOK  []bool // '/' at i starts a regex literal
	notURL   []bool // "//" at i is not the "//" of a URL scheme
	prefixWS []bool // only spaces/tabs from the line start to i
	suffixWS []bool // only spaces/tabs from i to '\n', '\r' or end
}

func newJSScan(body string) *jsScan {
	n := len(body)
	s := &jsScan{body: body}
	s.strEnd = make([]int32, n+1)
	s.reEnd = make([]int32, n+1)
	s.blockEnd = make([]int32, n+1)
	s.lineEnd = make([]int32, n+1)
	s.tmplEnd = make([]int32, n+2)
	s.interp = make([]int32, n+2)
	s.regexOK = make([]bool, n+1)
	s.notURL = make([]bool, n+1)
	s.prefixWS = make([]bool, n+1)
	s.suffixWS = make([]bool, n+2)

	s.scanStrings()
	s.scanRegexes()
	s.scanComments()
	s.scanLines()
	s.scanTemplates()
	return s
}

// scanStrings fills strEnd. A backslash escapes the next byte, and an escaped
// CRLF is consumed as one line continuation. Any other '\n' ends an
// unterminated string.
func (s *jsScan) scanStrings() {
	body := s.body
	n := len(body)
	cont := [2][]int32{make([]int32, n+2), make([]int32, n+2)}
	for qi, q := range []byte{'"', '\''} {
		c := cont[qi]
		c[n] = -1
		c[n+1] = -1
		for j := n - 1; j >= 0; j-- {
			switch {
			case body[j] == '\n':
				c[j] = -1
			case body[j] == '\\':
				next := j + 2
				if j+3 <= n && body[j+1] == '\r' && j+2 < n && body[j+2] == '\n' {
					next = j + 3
				}
				if next > n {
					c[j] = -1
				} else {
					c[j] = c[next]
				}
			case body[j] == q:
				c[j] = int32(j + 1)
			default:
				c[j] = c[j+1]
			}
		}
	}
	for i := 0; i < n; i++ {
		switch body[i] {
		case '"':
			s.strEnd[i] = cont[0][i+1]
		case '\'':
			s.strEnd[i] = cont[1][i+1]
		}
	}
}

// scanRegexes fills reEnd. A regex ends at the first '/' outside a character
// class, then lowercase flags. An unescaped '\n' or '\r' ends it.
func (s *jsScan) scanRegexes() {
	body := s.body
	n := len(body)
	// st[j][class] is the end of a regex continued at j, or -1.
	st := [2][]int32{make([]int32, n+3), make([]int32, n+3)}
	for k := 0; k < 2; k++ {
		st[k][n] = -1
		st[k][n+1] = -1
		st[k][n+2] = -1
	}
	for j := n - 1; j >= 0; j-- {
		for cl := 0; cl < 2; cl++ {
			switch {
			case body[j] == '\n' || body[j] == '\r':
				st[cl][j] = -1
			case body[j] == '\\':
				next := j + 2
				if next > n {
					st[cl][j] = -1
				} else {
					st[cl][j] = st[cl][next]
				}
			case body[j] == '[':
				st[cl][j] = st[1][j+1]
			case body[j] == ']':
				st[cl][j] = st[0][j+1]
			case body[j] == '/' && cl == 0:
				k := j + 1
				for k < n && body[k] >= 'a' && body[k] <= 'z' {
					k++
				}
				st[cl][j] = int32(k)
			default:
				st[cl][j] = st[cl][j+1]
			}
		}
	}
	for i := 0; i < n; i++ {
		if body[i] == '/' {
			s.reEnd[i] = st[0][i+1]
		}
	}
}

func (s *jsScan) scanComments() {
	body := s.body
	n := len(body)
	// nextClose[i] is the first index >= i where "*/" starts, or -1.
	nextClose := make([]int32, n+2)
	nextClose[n] = -1
	nextClose[n+1] = -1
	for i := n - 1; i >= 0; i-- {
		nextClose[i] = nextClose[i+1]
		if i+1 < n && body[i] == '*' && body[i+1] == '/' {
			nextClose[i] = int32(i)
		}
	}
	nextNL := int32(n)
	for i := n - 1; i >= 0; i-- {
		if body[i] == '\n' {
			nextNL = int32(i)
		}
		if body[i] == '/' && i+1 < n && body[i+1] == '*' {
			if c := nextClose[i+2]; c < 0 {
				s.blockEnd[i] = -1
			} else {
				s.blockEnd[i] = c + 2
			}
		}
		s.lineEnd[i] = nextNL
	}
	// regexAllowedAt and the URL-scheme check look left, so compute them forward.
	for i := 0; i < n; i++ {
		if body[i] != '/' {
			continue
		}
		if i+1 < n && body[i+1] != '/' && body[i+1] != '*' {
			s.regexOK[i] = regexAllowedAt(body, i)
		}
		if i+1 < n && body[i+1] == '/' {
			s.notURL[i] = !(isURLScheme(body[:i]) && urlFollows(body, i+2))
		}
	}
}

func (s *jsScan) scanLines() {
	body := s.body
	n := len(body)
	clean := true
	for i := 0; i < n; i++ {
		s.prefixWS[i] = clean
		switch c := body[i]; {
		case c == '\n' || c == '\r':
			clean = true
		case c != ' ' && c != '\t':
			clean = false
		}
	}
	s.suffixWS[n] = true
	for i := n - 1; i >= 0; i-- {
		c := body[i]
		if c == '\n' || c == '\r' {
			s.suffixWS[i] = true
		} else {
			s.suffixWS[i] = (c == ' ' || c == '\t') && s.suffixWS[i+1]
		}
	}
}

// scanTemplates fills tmplEnd and interp from the end of the script, so every
// nested result is already known.
func (s *jsScan) scanTemplates() {
	body := s.body
	n := len(body)
	for p := n; p >= 0; p-- {
		s.tmplEnd[p] = -1
		s.interp[p] = -1
		if p == n {
			continue
		}
		// template content starting at p
		switch c := body[p]; {
		case c == '\\':
			next := p + 2
			if next > n {
				next = n
			}
			s.tmplEnd[p] = s.tmplEnd[next]
		case c == 0x60:
			s.tmplEnd[p] = int32(p)
		case c == '$' && p+1 < n && body[p+1] == '{':
			close := s.interp[p+2]
			if close >= 0 {
				s.tmplEnd[p] = s.tmplEnd[close+1]
			}
		default:
			s.tmplEnd[p] = s.tmplEnd[p+1]
		}
		// interpolation expression starting at p
		s.interp[p] = s.interpStep(p)
	}
}

// interpStep computes interp[p] from results at positions > p.
func (s *jsScan) interpStep(p int) int32 {
	body := s.body
	n := len(body)
	switch c := body[p]; {
	case c == '\\':
		next := p + 2
		if next > n {
			next = n
		}
		return s.interp[next]
	case c == '{':
		m := s.interp[p+1]
		if m < 0 {
			return -1
		}
		return s.interp[m+1]
	case c == '}':
		return int32(p)
	case c == '"' || c == '\'':
		if e := s.strEnd[p]; e >= 0 {
			return s.interp[e]
		}
	case c == '/':
		if e := s.nonCodeEnd(p); e > p {
			return s.interp[e]
		}
	case c == 0x60:
		e := s.tmplEnd[p+1]
		if e < 0 {
			return -1
		}
		return s.interp[e+1]
	}
	return s.interp[p+1]
}

// nonCodeEnd returns the index after the comment or regex literal starting at
// '/', or p when none starts there. Strings are handled by the caller.
func (s *jsScan) nonCodeEnd(p int) int {
	body := s.body
	if p+1 >= len(body) {
		return p
	}
	switch body[p+1] {
	case '/':
		if !s.notURL[p] {
			return p
		}
		return int(s.lineEnd[p])
	case '*':
		if s.blockEnd[p] < 0 {
			return p
		}
		return int(s.blockEnd[p])
	default:
		if s.regexOK[p] && s.reEnd[p] >= 0 {
			return int(s.reEnd[p])
		}
	}
	return p
}

// lastDirective scans the script once and returns the URL of the last
// sourceMappingURL directive that sits alone on its line in a real comment.
func (s *jsScan) lastDirective() string {
	body := s.body
	n := len(body)
	last := ""
	for i := 0; i < n; {
		c := body[i]
		switch {
		case c == 0x60:
			if e := s.tmplEnd[i+1]; e >= 0 {
				i = int(e) + 1
				continue
			}
		case c == '"' || c == '\'':
			if e := s.strEnd[i]; e >= 0 {
				i = int(e)
				continue
			}
		case c == '/':
			if i+1 < n && (body[i+1] == '/' || body[i+1] == '*') {
				e := s.nonCodeEnd(i)
				if e > i {
					if url, ok := s.directiveURL(i, e); ok {
						last = url
					}
					i = e
					continue
				}
			} else if e := s.nonCodeEnd(i); e > i {
				i = e
				continue
			}
		}
		i++
	}
	return last
}

func (s *jsScan) directiveURL(start, end int) (string, bool) {
	body := s.body
	if !s.prefixWS[start] {
		return "", false
	}
	re := sourceMappingURLLineRegex
	if body[start+1] == '*' {
		re = sourceMappingURLBlockRegex
		if !s.suffixWS[end] {
			return "", false
		}
	}
	m := re.FindStringSubmatch(strings.TrimRight(body[start:end], " \t\r"))
	if m == nil {
		return "", false
	}
	return m[1], true
}
