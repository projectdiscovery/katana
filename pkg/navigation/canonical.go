package navigation

import (
	"net/netip"
	"net/url"
	"strings"
)

// specialSchemes are the schemes a browser parses with the rules CanonicalURL
// applies: the host is a domain name or an address, the port is optional, a
// backslash separates path segments like a slash, and the path is resolved
// before the request is sent.
var specialSchemes = map[string]struct{}{
	"http":  {},
	"https": {},
	"ws":    {},
	"wss":   {},
	"ftp":   {},
}

// defaultPorts are the ports a browser leaves out of the URL it requests, so a
// URL that names one is the same URL as the one without it.
var defaultPorts = map[string]string{
	"http":  "80",
	"https": "443",
	"ws":    "80",
	"wss":   "443",
	"ftp":   "21",
}

// CanonicalURL returns raw in the form a browser requests it, so that one page
// reached through different spellings is one URL for the crawler. It applies to
// the URL of a reference a page makes, which a browser resolves before sending:
//
//   - the scheme and the host are lower case, since both are case-insensitive
//     and a page can spell them either way. Only the ASCII letters are folded:
//     a host in another script is left as written, since lower casing it is a
//     different name and naming it in ASCII is a decision the crawler does not
//     make
//   - a trailing dot on the host is kept: example.com. and example.com resolve
//     to the same address, but they are different authorities, and a virtual
//     host can tell them apart
//   - an empty port, or the port the scheme already implies, is dropped
//   - a backslash is read as a slash, as a browser reads it
//   - dot segments are resolved, including the ones written with %2e
//   - an empty path becomes "/", the path a browser requests for a bare host
//
// The query is left byte for byte as it was: a query a page wrote in its own
// charset is not the same bytes in another, and it is the server, not the
// crawler, that decides what those bytes mean. Anything that is not a URL of a
// special scheme, or that cannot be parsed, is returned unchanged.
func CanonicalURL(raw string) string {
	if raw == "" {
		return raw
	}
	original := raw
	scheme := schemeOf(raw)
	if _, ok := specialSchemes[scheme]; !ok {
		return raw
	}
	raw = slashBackslashes(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" {
		// the argument is returned as it came in: a URL that does not parse
		// keeps its bytes, including the backslashes the rewrite replaced
		return original
	}

	var builder strings.Builder
	builder.Grow(len(raw) + 1)
	builder.WriteString(scheme)
	builder.WriteString("://")
	if u.User != nil {
		builder.WriteString(u.User.String())
		builder.WriteByte('@')
	}
	builder.WriteString(canonicalHost(u.Host, scheme))
	builder.WriteString(canonicalPath(u.EscapedPath()))
	if u.RawQuery != "" || u.ForceQuery {
		builder.WriteByte('?')
		builder.WriteString(u.RawQuery)
	}
	if u.Fragment != "" {
		builder.WriteByte('#')
		builder.WriteString(u.EscapedFragment())
	}
	return builder.String()
}

// schemeOf returns the lower case scheme of raw, the text before "://", or an
// empty string when raw does not start with one.
func schemeOf(raw string) string {
	end := strings.Index(raw, "://")
	if end <= 0 {
		return ""
	}
	scheme := raw[:end]
	for i := 0; i < len(scheme); i++ {
		c := scheme[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return ""
		}
	}
	return strings.ToLower(scheme)
}

// slashBackslashes reads every backslash of a URL as a slash, up to the query.
// A browser does the same for a special scheme, where a backslash is not a
// legal character in the authority or the path, and a page written by a Windows
// tool spells its links that way. A backslash in the query is a query byte like
// any other and is left alone.
func slashBackslashes(raw string) string {
	if !strings.Contains(raw, `\`) {
		return raw
	}
	end := len(raw)
	for i := 0; i < len(raw); i++ {
		if raw[i] == '?' || raw[i] == '#' {
			end = i
			break
		}
	}
	return strings.ReplaceAll(raw[:end], `\`, "/") + raw[end:]
}

// canonicalHost returns hostport in the form a browser requests it: the host
// lower case, a trailing dot kept as written, and the port only when the scheme
// does not already imply it. The dot stays because example.com. is a different
// authority from example.com, and the crawl keys the two apart. An address
// keeps its brackets.
func canonicalHost(hostport, scheme string) string {
	host, port := hostport, ""
	if strings.HasPrefix(hostport, "[") {
		if end := strings.LastIndexByte(hostport, ']'); end != -1 {
			host = hostport[:end+1]
			if rest := hostport[end+1:]; strings.HasPrefix(rest, ":") {
				port = rest[1:]
			}
		}
	} else if i := strings.LastIndexByte(hostport, ':'); i != -1 {
		host, port = hostport[:i], hostport[i+1:]
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		host = addr.String()
		// an address with a zone writes it as %zone, and a URL writes that
		// percent sign as %25: a bare % starts an escape the request rejects
		host = strings.Replace(host, "%", "%25", 1)
		if addr.Is6() {
			host = "[" + host + "]"
		}
	} else {
		host = asciiLower(host)
	}
	// a port is a number: 080 is port 80, as a browser reads it
	if len(port) > 1 {
		if port = strings.TrimLeft(port, "0"); port == "" {
			port = "0"
		}
	}
	if port == "" || port == defaultPorts[scheme] {
		return host
	}
	return host + ":" + port
}

// asciiLower folds the ASCII letters of s to lower case and leaves every other
// byte alone. A host is case-insensitive in ASCII only: lower casing a name in
// another script is a different name.
func asciiLower(s string) string {
	upper := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			upper = true
			break
		}
	}
	if !upper {
		return s
	}
	folded := []byte(s)
	for i, c := range folded {
		if c >= 'A' && c <= 'Z' {
			folded[i] = c + 'a' - 'A'
		}
	}
	return string(folded)
}

// explicitScheme returns the lower case scheme a reference names, or an empty
// string when the reference has none of its own. A scheme is the text before a
// colon that comes before any slash, question mark or hash, and it has to be a
// scheme name: a letter first, then letters, digits, "+", "-" and ".".
func explicitScheme(reference string) string {
	for i := 0; i < len(reference); i++ {
		switch c := reference[i]; {
		case c == ':':
			if i == 0 {
				return ""
			}
			return strings.ToLower(reference[:i])
		case c == '/' || c == '?' || c == '#':
			return ""
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return ""
		}
	}
	return ""
}

// canonicalPath resolves the path of a URL the way a browser does before it
// sends the request: a dot segment, written plainly or as %2e, is resolved
// against the segments before it. The path stays escaped, so a segment the page
// encoded stays encoded and a slash that was written as %2F stays part of its
// segment.
func canonicalPath(escapedPath string) string {
	if escapedPath == "" {
		return "/"
	}
	leading := strings.HasPrefix(escapedPath, "/")
	segments := strings.Split(escapedPath, "/")
	kept := make([]string, 0, len(segments))
	for i, segment := range segments {
		if i == 0 && leading {
			continue
		}
		last := i == len(segments)-1
		switch dotSegments(segment) {
		case dotSegmentSingle:
			if last {
				kept = append(kept, "")
			}
		case dotSegmentDouble:
			if len(kept) > 0 {
				kept = kept[:len(kept)-1]
			}
			if last {
				kept = append(kept, "")
			}
		default:
			kept = append(kept, segment)
		}
	}
	path := strings.Join(kept, "/")
	if leading {
		path = "/" + path
	}
	if path == "" {
		return "/"
	}
	return path
}

type dotSegment int

const (
	dotSegmentNone dotSegment = iota
	dotSegmentSingle
	dotSegmentDouble
)

// dotSegments reports which dot segment a path segment is. A browser reads the
// dots of a path segment whatever their case and whether they are written
// plainly or as the percent escape %2e, so ".", "%2e", "..", ".%2e", "%2e." and
// "%2e%2e" are the two dot segments.
func dotSegments(segment string) dotSegment {
	if segment == "" {
		return dotSegmentNone
	}
	dots := 0
	for i := 0; i < len(segment); {
		switch {
		case segment[i] == '.':
			dots++
			i++
		case i+2 < len(segment) && segment[i] == '%' && strings.EqualFold(segment[i:i+3], "%2e"):
			dots++
			i += 3
		default:
			return dotSegmentNone
		}
	}
	switch dots {
	case 1:
		return dotSegmentSingle
	case 2:
		return dotSegmentDouble
	}
	return dotSegmentNone
}

// literalDotSegments writes each whole dot segment of a reference as the dots
// it stands for, leaving the query and the fragment alone. The resolver reads
// ".", ".." and their percent-escaped spellings in one ordered pass only when
// they are written as dots, so the escaped ones are written that way first.
func literalDotSegments(reference string) string {
	if !strings.Contains(strings.ToLower(reference), "%2e") {
		return reference
	}
	end := len(reference)
	for i := 0; i < len(reference); i++ {
		if reference[i] == '?' || reference[i] == '#' {
			end = i
			break
		}
	}
	head := reference[:end]
	segments := strings.Split(head, "/")
	changed := false
	for i, segment := range segments {
		switch dotSegments(segment) {
		case dotSegmentSingle:
			segments[i] = "."
			changed = true
		case dotSegmentDouble:
			segments[i] = ".."
			changed = true
		}
	}
	if !changed {
		return reference
	}
	return strings.Join(segments, "/") + reference[end:]
}
