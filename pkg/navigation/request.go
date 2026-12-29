package navigation

import (
	"net"
	"net/http"
	"net/url"

	"golang.org/x/net/idna"
)

// Depth is the depth of a navigation
type Depth struct{}

// Request is a navigation request for the crawler
type Request struct {
	Method         string              `json:"method,omitempty"`
	URL            string              `json:"endpoint,omitempty"`
	Body           string              `json:"body,omitempty"`
	Depth          int                 `json:"-"`
	SkipValidation bool                `json:"-"`
	Headers        map[string]string   `json:"headers,omitempty"`
	Tag            string              `json:"tag,omitempty"`
	Attribute      string              `json:"attribute,omitempty"`
	RootHostname   string              `json:"-"`
	Source         string              `json:"source,omitempty"`
	CustomFields   map[string][]string `json:"custom_fields,omitempty"`
	Raw            string              `json:"raw,omitempty"`
	// Agent names the identity that found the request when a crawl runs as
	// several identities. It is empty for a crawl as one identity.
	Agent string `json:"agent,omitempty"`
	// OutOfScope marks a discovered request kept only for -display-out-scope,
	// so it does not consume the dedup keys of an in-scope discovery or fetch.
	OutOfScope bool `json:"-"`
}

// RequestURL returns the request URL for the navigation
func (n *Request) RequestURL() string {
	switch n.Method {
	case http.MethodGet:
		return n.URL
	case http.MethodPost:
		return n.URL + ":" + n.Body
	case http.MethodPut, http.MethodPatch, http.MethodDelete:
		return n.URL + ":" + n.Body
	}
	return ""
}

// RequestKey is the key the crawler dedupes on. It is RequestURL with the
// method in front for every method that carries a body: a post, put, patch
// and delete to one url may send the same body, or none at all, and are four
// different requests. The method matters for post too, because without it a
// post key is just "url:body", which is also the key of a get whose url ends
// in ":body" (a colon is legal in a path segment), so whichever of the two
// the crawl found second was dropped as a duplicate of the first.
func (n *Request) RequestKey() string {
	return n.RequestKeyFor(n.RequestURL())
}

// RequestKeyFor is RequestKey for a url the caller has normalized, such as one
// with its query parameters removed. The url stands in for RequestURL, and the
// method is still part of the key.
func (n *Request) RequestKeyFor(url string) string {
	switch n.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return n.Method + " " + url
	}
	return url
}

// NewNavigationRequestURLFromResponse builds a navigation request for a
// reference the document makes; a URL a script built must go through
// NewScriptNavigationRequestURL, which writes its query as UTF-8.
func NewNavigationRequestURLFromResponse(path, source, tag, attribute string, resp *Response) *Request {
	return newNavigationRequestURL(resp.DocumentURL(path), source, tag, attribute, resp)
}

// NewScriptNavigationRequestURL builds a navigation request for a URL a script
// built, such as a fetch() target mined from a script, whose query a browser
// sends as UTF-8 whatever the charset of the page it was found on.
func NewScriptNavigationRequestURL(path, source, tag, attribute string, resp *Response) *Request {
	return newNavigationRequestURL(resp.ScriptURL(path), source, tag, attribute, resp)
}

func newNavigationRequestURL(requestURL, source, tag, attribute string, resp *Response) *Request {
	request := &Request{
		Method:       http.MethodGet,
		URL:          asciiHost(requestURL),
		RootHostname: resp.RootHostname,
		Depth:        resp.Depth,
		Source:       source,
		Attribute:    attribute,
		Tag:          tag,
	}
	return request
}

// ASCIIHost returns rawURL with its host in the ASCII form a browser sends, for
// the requests a parser builds where it finds them rather than through
// newNavigationRequestURL. A URL that does not parse, or a host that is already
// ASCII, is returned as it was written.
func ASCIIHost(rawURL string) string {
	return asciiHost(rawURL)
}

// asciiHost returns rawURL with its host in the ASCII form a browser sends.
// A host written in its own script is not a name the resolver can look up, and
// the two spellings of one host are two hosts to the scope check and to the
// dedupe, so a reference is turned into the single form the request is made
// with. A URL that does not parse, or a host that is already ASCII, is left as
// it is.
func asciiHost(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return rawURL
	}
	host := parsed.Hostname()
	if host == "" || isASCIIHost(host) {
		return rawURL
	}
	ascii, err := hostProfile.ToASCII(host)
	if err != nil || ascii == "" || hasHostDelimiter(ascii) {
		return rawURL
	}
	if port := parsed.Port(); port != "" {
		parsed.Host = net.JoinHostPort(ascii, port)
	} else {
		parsed.Host = ascii
	}
	return parsed.String()
}

// hostProfile is the profile a host is converted with. A browser converts hosts
// whose labels the STD3 lookup refuses: an underscore is common in real names,
// and a leading or trailing hyphen is converted all the same, so those two
// checks are off. The joiner and BiDi rules stay on, since they are what stops a
// host that reads as one name from resolving as another.
var hostProfile = idna.New(
	idna.MapForLookup(),
	idna.StrictDomainName(false),
	idna.CheckHyphens(false),
	idna.CheckJoiners(true),
	idna.BidiRule(),
)

// hasHostDelimiter reports whether host holds a character a host cannot
// contain. The relaxed profile maps some of them onto the delimiters of a URL:
// a fullwidth colon becomes the port separator and a fullwidth solidus becomes
// %2F, so a character written inside the host would move the boundary of the
// authority. A reference whose mapped host holds one is left as it was written.
func hasHostDelimiter(host string) bool {
	for _, r := range host {
		switch r {
		case ':', '/', '\\', '?', '#', '@', '[', ']', '%', '<', '>', '"', '\'', ' ', '|', '^':
			return true
		}
		if r <= 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// isASCIIHost reports whether every byte of host is ASCII, which is the form
// the resolver takes as it is written.
func isASCIIHost(host string) bool {
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			return false
		}
	}
	return true
}
