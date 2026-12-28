package utils

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/projectdiscovery/gologger"
	urlutil "github.com/projectdiscovery/utils/url"
)

// IsURL returns true if a provided string is URL
func IsURL(url string) bool {
	if value, err := urlutil.Parse(url); err == nil {
		return value.Hostname() != ""
	} else {
		gologger.Debug().Msgf("IsURL: failed to parse url %v got %v", url, err)
	}
	return false
}

// LinkValue is one link-value of a Link header: the target and the rel
// parameter that says what the target is for.
type LinkValue struct {
	Target string
	Rel    string
}

// ParseLinkTag parses a Link header value (RFC 8288) returning the link targets.
func ParseLinkTag(value string) []string {
	values := ParseLinkTagValues(value)
	urls := make([]string, 0, len(values))
	for _, link := range values {
		urls = append(urls, link.Target)
	}
	return urls
}

// ParseLinkTagValues parses a Link header value (RFC 8288) returning the
// link-values with the rel each one names.
//
// Each link-value is a <target> followed by optional ;-separated parameters,
// and link-values are separated by commas. Commas and semicolons are legal
// inside the <target> and inside quoted parameter values, so the value is
// scanned rather than split on those characters.
func ParseLinkTagValues(value string) []LinkValue {
	values := make([]LinkValue, 0)
	unclosed := false

	for i := 0; i < len(value); {
		start := strings.IndexByte(value[i:], '<')
		if start == -1 {
			break
		}
		start += i + 1
		end := strings.IndexByte(value[start:], '>')
		if end == -1 {
			break
		}
		end += start
		// a '<' before the closing '>' means the earlier bracket was never
		// closed, so the target starts at the last one
		if lt := strings.LastIndexByte(value[start:end], '<'); lt != -1 {
			start += lt + 1
		}
		// an empty target is a valid URI reference (the current document)
		target := strings.TrimSpace(value[start:end])

		// read the parameters up to the comma that ends this link-value,
		// ignoring commas inside quoted strings
		i = end + 1
		rel := ""
		relSeen := false
		paramStart := i
		flushParam := func(stop int) {
			// the first rel is the one a reader takes; a second one is not
			// defined by the header, so it is ignored. An empty rel is still
			// the first one, and it leaves the target without a rel.
			if relSeen {
				return
			}
			if param, ok := linkParam(value[paramStart:stop], "rel"); ok {
				rel = param
				relSeen = true
			}
		}
		closed := false
		// once a quote has no closing quote, no later quote can have one
		// either, so the rest of the value is scanned for commas only
	scan:
		for ; i < len(value); i++ {
			switch value[i] {
			case '"':
				// a quote that is never closed is not a quoted string, so it
				// must not hide the separator or the links that follow
				if unclosed {
					break
				}
				if q := closingQuote(value, i+1); q != -1 {
					i = q
				} else {
					unclosed = true
				}
			case ';':
				flushParam(i)
				paramStart = i + 1
			case ',':
				flushParam(i)
				i++
				closed = true
				break scan
			}
		}
		if !closed {
			// the last link-value ends with the header
			flushParam(len(value))
		}
		values = append(values, LinkValue{Target: target, Rel: rel})
	}
	return values
}

// linkParam returns the value of the named parameter of one link-value, and
// whether the parameter is there at all: a parameter can name an empty value,
// and an empty value is not the same as a missing one. The value may be
// quoted, and a quoted value carries backslash escapes.
func linkParam(segment, name string) (string, bool) {
	segment = strings.TrimSpace(segment)
	if segment == "" {
		return "", false
	}
	key, value, ok := strings.Cut(segment, "=")
	if !ok || !strings.EqualFold(strings.TrimSpace(key), name) {
		return "", false
	}
	value = strings.TrimSpace(value)
	if len(value) >= 2 && value[0] == '"' {
		return unquoteHTTP(value), true
	}
	return value, true
}

// unquoteHTTP removes the quotes of a quoted-string and the backslash of every
// quoted-pair, keeping the byte the backslash escaped. RFC 7230 defines the
// pair, not the escape sequences of a programming language, so "\c" is "c"
// and not an invalid escape.
func unquoteHTTP(value string) string {
	value = strings.TrimSuffix(strings.TrimPrefix(value, `"`), `"`)
	if !strings.Contains(value, `\`) {
		return value
	}
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' && i+1 < len(value) {
			i++
		}
		b.WriteByte(value[i])
	}
	return b.String()
}

// closingQuote returns the index of the quote that closes a quoted string whose
// content starts at from, or -1 when there is none.
func closingQuote(value string, from int) int {
	for j := from; j < len(value); j++ {
		switch value[j] {
		case '\\':
			j++
		case '"':
			return j
		}
	}
	return -1
}

// refreshTarget returns the start of the target in a refresh value, following
// the WHATWG refresh parsing: an optional time, an optional ";" or "," and an
// optional "url=" prefix. The keyword is only recognised there, so "0; curl=/x"
// has the target "curl=/x". Indexes always refer to value itself.
func refreshTarget(value string) int {
	skipSpace := func(i int) int {
		for i < len(value) && isRefreshSpace(value[i]) {
			i++
		}
		return i
	}
	i := skipSpace(0)
	start := i
	for i < len(value) && (value[i] >= '0' && value[i] <= '9' || value[i] == '.') {
		i++
	}
	hasTime := i > start
	// the time must be followed by a separator, whitespace or the end, so
	// "0/x" and "0url=/x" are not refresh values
	if hasTime && i < len(value) && !isRefreshSpace(value[i]) && value[i] != ';' && value[i] != ',' {
		return -1
	}
	i = skipSpace(i)
	if i < len(value) && (value[i] == ';' || value[i] == ',') {
		i = skipSpace(i + 1)
	}
	if i+len("url") <= len(value) && asciiEqualFold(value[i:i+len("url")], "url") {
		j := skipSpace(i + len("url"))
		if j < len(value) && value[j] == '=' {
			return skipSpace(j + 1)
		}
	}
	if !hasTime {
		return -1
	}
	return i
}

func isRefreshSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\f' || b == '\r'
}

// asciiEqualFold compares s with the lowercase ASCII string lower.
func asciiEqualFold(s, lower string) bool {
	if len(s) != len(lower) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != lower[i] {
			return false
		}
	}
	return true
}

// ParseRefreshTag parses refresh tag values returning found urls
//
// The "url" keyword is matched case-insensitively, whitespace around "=" is
// allowed and the target may be wrapped in single or double quotes, as in
// "0; URL='/next'".
func ParseRefreshTag(value string) string {
	idx := refreshTarget(value)
	if idx == -1 {
		return ""
	}
	chunk := value[idx:]
	if chunk != "" && (chunk[0] == '"' || chunk[0] == '\'') {
		quote := chunk[0]
		chunk = chunk[1:]
		if end := strings.IndexByte(chunk, quote); end != -1 {
			chunk = chunk[:end]
		}
	}
	chunk = strings.TrimSuffix(chunk, ";")
	return chunk
}

// WebUserAgent returns the chrome-web user agent
func WebUserAgent() string {
	return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36"
}

func FlattenHeaders(headers map[string][]string) map[string]string {
	h := make(map[string]string)
	for k, v := range headers {
		h[k] = strings.Join(v, ";")
	}
	return h
}

// ReplaceAllQueryParam replaces all the query param with the given value
func ReplaceAllQueryParam(reqUrl, val string) string {
	u, err := urlutil.Parse(reqUrl)
	if err != nil {
		return reqUrl
	}
	params := u.Query()
	var keys []string
	params.Iterate(func(key string, value []string) bool {
		keys = append(keys, key)
		return true
	})
	// the key must not depend on the order the parameters were written in
	sort.Strings(keys)
	for _, key := range keys {
		params.Del(key)
	}
	for _, key := range slices.Compact(keys) {
		params.Set(key, "")
	}
	u.RawQuery = params.Encode()
	return u.String()
}

// ExtractParentPaths returns all path directories for a given URL.
//
// The parents are built from the escaped path, so a %2F, %3F or %23 in a
// segment stays part of that segment instead of becoming a separator, a query
// or a fragment of the parent URL, and a space stays %20. Empty and "." segments
// are dropped and ".." removes the segment before it, so the parents of
// /a//b/./c/../d are /a/b and /a, with no empty or dotted directory among them.
// A URL with no scheme or host has no parents to request.
func ExtractParentPaths(rawurl string) []string {
	u, err := urlutil.Parse(rawurl)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil
	}

	var parts []string
	for _, part := range strings.Split(u.EscapedPath(), "/") {
		switch part {
		case "", ".":
		case "..":
			if len(parts) > 0 {
				parts = parts[:len(parts)-1]
			}
		default:
			parts = append(parts, part)
		}
	}
	urls := []string{}
	for i := len(parts) - 1; i > 0; i-- {
		urls = append(urls, fmt.Sprintf("%s://%s/%s", u.Scheme, u.Host, strings.Join(parts[:i], "/")))
	}
	return urls
}
