package navigation

import (
	"net/http"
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
	path = cleanURLReference(path)
	if strings.HasPrefix(path, "#") {
		return ""
	}

	// the fragment is not requested, and a "%" in it must not lose the link
	path, _, _ = strings.Cut(path, "#")

	absURL, err := n.Resp.Request.URL.Parse(escapeStrayPercents(path))
	if err != nil {
		return ""
	}
	absURL.Fragment = ""
	// an internationalized host names a page a resolver is asked for in its
	// ASCII form, which is the form a browser requests and the form the page
	// would be deduplicated by
	absURL.Host = AsciiHostPort(absURL.Host)
	if absURL.Scheme == "//" {
		absURL.Scheme = n.Resp.Request.URL.Scheme
	}
	if script {
		return EncodeQueryAsUTF8(absURL.String())
	}
	return EncodeQueryInCharset(absURL.String(), n.Charset)
}

func (n Response) IsRedirect() bool {
	return n.StatusCode >= 300 && n.StatusCode <= 399
}
