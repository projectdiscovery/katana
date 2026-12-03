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
	Resp               *http.Response    `json:"-"`
	Depth              int               `json:"-"`
	Reader             *goquery.Document `json:"-"`
	StatusCode         int               `json:"status_code,omitempty"`
	Headers            Headers           `json:"headers,omitempty"`
	Body               string            `json:"body,omitempty"`
	ContentLength      int64             `json:"content_length,omitempty"`
	RootHostname       string            `json:"-"`
	Technologies       []string          `json:"technologies,omitempty"`
	Raw                string            `json:"raw,omitempty"`
	Forms              []Form            `json:"forms,omitempty"`
	XhrRequests        []Request         `json:"xhr_requests,omitempty"`
	StoredResponsePath string            `json:"stored_response_path,omitempty"`
	KnowledgeBase      map[string]any    `json:"knowledgebase,omitempty"`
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

func (n Response) AbsoluteURL(path string) string {
	path = cleanURLReference(path)
	if strings.HasPrefix(path, "#") {
		return ""
	}

	absURL, err := n.documentBase().Parse(path)
	if err != nil {
		return ""
	}
	absURL.Fragment = ""
	if absURL.Scheme == "//" {
		absURL.Scheme = n.Resp.Request.URL.Scheme
	}
	final := absURL.String()
	return final
}

// documentBase returns the URL that relative references in the document
// resolve against: the first <base href> when it is an absolute http or https
// URL, and the page URL otherwise.
func (n Response) documentBase() *url.URL {
	if n.Reader != nil {
		if href, ok := n.Reader.Find("base[href]").First().Attr("href"); ok {
			if baseURL, err := url.Parse(cleanURLReference(href)); err == nil && baseURL.Hostname() != "" && (baseURL.Scheme == "http" || baseURL.Scheme == "https") {
				return baseURL
			}
		}
	}
	return n.Resp.Request.URL
}

func (n Response) IsRedirect() bool {
	return n.StatusCode >= 300 && n.StatusCode <= 399
}
