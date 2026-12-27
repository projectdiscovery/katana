package navigation

import (
	"net/http"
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
		URL:          requestURL,
		RootHostname: resp.RootHostname,
		Depth:        resp.Depth,
		Source:       source,
		Attribute:    attribute,
		Tag:          tag,
	}
	return request
}
