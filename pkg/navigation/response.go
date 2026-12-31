package navigation

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/PuerkitoBio/goquery"
	jsoniter "github.com/json-iterator/go"
)

type Headers map[string]string

type Form struct {
	Method     string   `json:"method,omitempty"`
	Action     string   `json:"action,omitempty"`
	Enctype    string   `json:"enctype,omitempty"`
	Parameters []string `json:"parameters,omitempty"`
}

func (h *Headers) MarshalJSON() ([]byte, error) {
	hCopy := make(Headers)
	for k, v := range *h {
		k := strings.ToLower(k)
		hCopy[k] = v
	}
	return jsoniter.Marshal(hCopy)
}

// Response is a response generated from crawler navigation
type Response struct {
	Resp       *http.Response    `json:"-"`
	Depth      int               `json:"-"`
	Reader     *goquery.Document `json:"-"`
	StatusCode int               `json:"status_code,omitempty"`
	Headers    Headers           `json:"headers,omitempty"`
	Body       string            `json:"body,omitempty"`
	// Charset names the charset the body was read in when it is not UTF-8.
	// References in a page carry their query in the page's charset, so the
	// URL built from one has to put it back.
	Charset string `json:"-"`
	// BodyIsUTF8 is set when Body is the browser's serialized DOM, which is
	// UTF-8 under any charset the response header or a meta element declares.
	BodyIsUTF8         bool           `json:"-"`
	ContentLength      int64          `json:"content_length,omitempty"`
	RootHostname       string         `json:"-"`
	Technologies       []string       `json:"technologies,omitempty"`
	Raw                string         `json:"raw,omitempty"`
	Forms              []Form         `json:"forms,omitempty"`
	XhrRequests        []Request      `json:"xhr_requests,omitempty"`
	StoredResponsePath string         `json:"stored_response_path,omitempty"`
	KnowledgeBase      map[string]any `json:"knowledgebase,omitempty"`
	// Extra carries caller-defined data attached to the result by a library
	// user, e.g. from the hybrid engine's AfterLoad hook. katana never sets
	// or reads it.
	Extra map[string]any `json:"extra,omitempty"`
}

// cleanURLReference strips what a browser strips from a url attribute before
// resolving it: leading and trailing C0 control characters and spaces, and
// every ASCII tab and newline.
func cleanURLReference(path string) string {
	path = strings.TrimFunc(path, func(r rune) bool { return r <= 0x20 })
	if strings.ContainsAny(path, "\t\n\r") {
		path = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(path)
	}
	return path
}

// escapeStrayPercents writes a "%" that starts no escape sequence before the
// query as "%25". A browser requests such a link, but url.Parse rejects it.
func escapeStrayPercents(path string) string {
	path, query, hasQuery := strings.Cut(path, "?")
	var sb strings.Builder
	for i := 0; i < len(path); i++ {
		sb.WriteByte(path[i])
		if path[i] == '%' && (i+2 >= len(path) || !isHexDigit(path[i+1]) || !isHexDigit(path[i+2])) {
			sb.WriteString("25")
		}
	}
	if hasQuery {
		sb.WriteString("?" + query)
	}
	return sb.String()
}

// DocumentURL resolves a reference the document itself makes, writing its
// query in the charset of the page; a URL a script built must use ScriptURL
// instead, because a script's strings are UTF-8 whatever charset the page was
// served in, and encoding them as the page's charset sends the wrong bytes.
func (n Response) DocumentURL(path string) string {
	return n.absoluteURL(path, false)
}

// AbsoluteURL is the document rule under its old name, kept for callers
// outside this package; a URL a script built must use ScriptURL instead,
// because a script's strings are UTF-8 whatever charset the page was served
// in.
func (n Response) AbsoluteURL(path string) string {
	return n.DocumentURL(path)
}

// ScriptURL resolves a URL a script builds, such as the target of a fetch()
// call or a string assigned to location, which a browser always sends as
// UTF-8.
func (n Response) ScriptURL(path string) string {
	return n.absoluteURL(path, true)
}

// absoluteURL is the single place a reference becomes a request URL; the two
// resolvers above differ only in the charset the query is written in.
func (n Response) absoluteURL(path string, script bool) string {
	if n.Resp == nil || n.Resp.Request == nil || n.Resp.Request.URL == nil {
		return ""
	}
	resolved := ResolveReference(n.Resp.Request.URL, path)
	if resolved == "" {
		return ""
	}
	// the query encoding serializes the URL when it changes the query, and a
	// serialization writes the host its own way, so the canonical form is taken
	// again: a reference with a query that needed encoding and one with the same
	// query already encoded are one URL
	if script {
		return CanonicalURL(EncodeQueryAsUTF8(resolved))
	}
	return CanonicalURL(EncodeQueryInCharset(resolved, n.Charset))
}

// ResolveReference returns reference resolved against base in the form a
// browser requests it, or an empty string when the reference names nothing to
// request. It is the one place a reference becomes a URL, so a page's own
// references, the Location of a redirect and the target the client follows are
// all read the same way.
func ResolveReference(base *url.URL, reference string) string {
	if base == nil {
		return ""
	}
	reference = cleanURLReference(reference)
	// a reference that names nothing once it is cleaned, such as an href of one
	// space, is the page's own URL: a browser requests the base for it
	if strings.HasPrefix(reference, "#") {
		return ""
	}
	// the fragment is not requested, and a "%" in it must not lose the link
	reference, _, _ = strings.Cut(reference, "#")
	reference = escapeStrayPercents(reference)
	// a reference is read the way a browser reads it before it is resolved: a
	// backslash separates path segments like a slash, and a dot segment written
	// as %2e is a dot segment. Both have to be read before the resolver runs:
	// it escapes a backslash instead of reading it, and it drops a literal ".."
	// with the segment before it, so "%2e%2e/../x" would lose the encoded
	// segment instead of resolving it in order.
	scheme := explicitScheme(reference)
	if scheme == "" {
		scheme = strings.ToLower(base.Scheme)
	}
	// an absolute reference is read with its own scheme: a backslash or a dot
	// segment in an ssh: or mailto: reference is that scheme's business
	if _, special := specialSchemes[scheme]; special {
		reference = literalDotSegments(slashBackslashes(reference))
		// a browser reads a run of slashes as the authority marker: three or
		// more of them name a host the same way two do
		reference = trimExtraSlashes(reference)
		// and a reference written with the page's own scheme and no "//" is a
		// path on the page, not an authority: "https:/login" is /login
		reference = dropRepeatedScheme(base.Scheme, reference)
		// a scheme that is followed by a run of slashes names a host however
		// many slashes there are: https:///cdn.example.com/a is that host
		reference = collapseAuthoritySlashes(reference)
	}
	resolved, err := base.Parse(reference)
	if err != nil {
		return ""
	}
	resolved.Fragment = ""
	if resolved.Scheme == "//" {
		resolved.Scheme = base.Scheme
	}
	resolved.RawQuery = queryEscaper.Replace(resolved.RawQuery)
	return CanonicalURL(resolved.String())
}

// queryEscaper escapes the printable ASCII characters that are not allowed in
// a query and that a browser escapes. url.Parse keeps them as written, and a
// raw space ends the request target, so a server answers it with 400. A browser
// escapes "'" too, but it is a legal query character and is kept.
var queryEscaper = strings.NewReplacer(" ", "%20", `"`, "%22", "<", "%3C", ">", "%3E")

// trimExtraSlashes reads three or more leading slashes as the two that name a
// host: a script written by a tool that joined a root and a path can spell a
// host that way, and a browser loads it from the host.
func trimExtraSlashes(reference string) string {
	if !strings.HasPrefix(reference, "///") {
		return reference
	}
	trimmed := strings.TrimLeft(reference, "/")
	return "//" + trimmed
}

// collapseAuthoritySlashes reads a run of slashes after a scheme as the two
// that name a host: a reference written with three of them, or with a scheme
// other than the page's without the two, names a host a browser loads from.
func collapseAuthoritySlashes(reference string) string {
	scheme := explicitScheme(reference)
	if scheme == "" {
		return reference
	}
	if _, special := specialSchemes[scheme]; !special {
		return reference
	}
	rest := reference[len(scheme)+1:]
	if !strings.HasPrefix(rest, "/") {
		if rest == "" || strings.HasPrefix(rest, "?") || strings.HasPrefix(rest, "#") {
			return reference
		}
		return reference[:len(scheme)+1] + "//" + rest
	}
	slashes := 0
	for slashes < len(rest) && rest[slashes] == '/' {
		slashes++
	}
	if slashes == 2 {
		return reference
	}
	return reference[:len(scheme)+1] + "//" + rest[slashes:]
}

// dropRepeatedScheme drops a scheme the page already uses when the reference
// does not follow it with "//": a browser reads "https:/login" and
// "https:login" on an https page as a path on that page.
func dropRepeatedScheme(baseScheme, reference string) string {
	scheme := explicitScheme(reference)
	if scheme == "" || !strings.EqualFold(scheme, baseScheme) {
		return reference
	}
	rest := reference[len(scheme)+1:]
	if strings.HasPrefix(rest, "//") {
		return reference
	}
	return rest
}

func (n Response) IsRedirect() bool {
	return n.StatusCode >= 300 && n.StatusCode <= 399
}
