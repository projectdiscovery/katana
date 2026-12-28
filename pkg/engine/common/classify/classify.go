// Package classify decides what a response is: a page the crawl should parse,
// or a document that only looks like one. An error template, a soft 404 and a
// bot-protection challenge are all served as ordinary responses, and every
// link they carry belongs to the error document rather than to the site, so
// parsing them hands the crawl URLs nobody linked to.
package classify

import (
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// Kind is what a response turned out to be.
type Kind int

const (
	// KindPage is a document to crawl.
	KindPage Kind = iota
	// KindSoftNotFound is an error document served with a 2xx status, whose
	// links belong to the error template.
	KindSoftNotFound
	// KindError is an error document served with an error status.
	KindError
	// KindChallenge is a bot-protection interstitial, not the page that was
	// asked for.
	KindChallenge
	// KindLoginWall is a sign-in page: its links are the site's, its form is
	// not something to submit.
	KindLoginWall
)

func (k Kind) String() string {
	switch k {
	case KindPage:
		return "page"
	case KindSoftNotFound:
		return "soft-404"
	case KindError:
		return "error"
	case KindChallenge:
		return "challenge"
	case KindLoginWall:
		return "login-wall"
	}
	return "unknown"
}

// Verdict is the classification of one response.
type Verdict struct {
	Kind Kind
	// Reason names the evidence, such as "404" or "not found template of /x".
	Reason string
}

// SkipParse reports whether the body of the response is an error document or a
// challenge page whose links are not part of the site.
func (v Verdict) SkipParse() bool {
	switch v.Kind {
	case KindSoftNotFound, KindError, KindChallenge:
		return true
	}
	return false
}

// SkipForms reports whether the response is a sign-in page whose form should
// not be submitted by the crawl.
func (v Verdict) SkipForms() bool {
	return v.Kind == KindLoginWall
}

// Input is the part of a response the classifier reads.
type Input struct {
	// URL is the URL that was requested, used to take the request out of the
	// body before it is compared with an error template.
	URL string
	// StatusCode is the status the server answered with.
	StatusCode int
	// ContentType is the response Content-Type header.
	ContentType string
	// Header holds the response headers.
	Header http.Header
	// Body is the response body as text.
	Body string
}

// Options configures a Classifier.
type Options struct {
	// MaxHosts is how many hosts keep a template set; the least recently seen
	// host is dropped first. Zero uses DefaultMaxHosts.
	MaxHosts int
	// MaxTemplates is how many error templates one host keeps. Zero uses
	// DefaultMaxTemplates.
	MaxTemplates int
	// HammingDistance is how far a body may sit from a stored template and
	// still be one. Zero uses DefaultHammingDistance.
	HammingDistance int
	// MinTemplateTokens is the smallest normalized template, in tokens, that
	// is worth remembering: a body shorter than this is too little to tell a
	// template from a page. Zero uses DefaultMinTemplateTokens.
	MinTemplateTokens int
	// ScanLimit bounds the part of a body that is read for markers, in bytes.
	// Zero uses DefaultScanLimit.
	ScanLimit int
}

// Defaults for Options.
const (
	DefaultMaxHosts          = 2048
	DefaultMaxTemplates      = 4
	DefaultHammingDistance   = 8
	DefaultMinTemplateTokens = 24
	DefaultScanLimit         = 64 << 10
)

// Classifier classifies responses and learns the error templates of each host.
// It is safe for concurrent use.
type Classifier struct {
	opts Options

	mu    sync.Mutex
	hosts map[string]*hostTemplates
	order []string
}

// New returns a classifier configured by opts.
func New(opts Options) *Classifier {
	if opts.MaxHosts <= 0 {
		opts.MaxHosts = DefaultMaxHosts
	}
	if opts.MaxTemplates <= 0 {
		opts.MaxTemplates = DefaultMaxTemplates
	}
	if opts.HammingDistance <= 0 {
		opts.HammingDistance = DefaultHammingDistance
	}
	if opts.MinTemplateTokens <= 0 {
		opts.MinTemplateTokens = DefaultMinTemplateTokens
	}
	if opts.ScanLimit <= 0 {
		opts.ScanLimit = DefaultScanLimit
	}
	return &Classifier{
		opts:  opts,
		hosts: make(map[string]*hostTemplates),
	}
}

// isDocument reports whether a Content-Type is one a page is served with. An
// empty header is treated as a document: the classifier then reads the body,
// which is what a caller that did not say gets.
func isDocument(contentType string) bool {
	if contentType == "" {
		return true
	}
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	}
	switch mediaType {
	case "text/html", "application/xhtml+xml", "text/plain":
		return true
	}
	return false
}

// Classify returns what in is. The evidence is read in the order that is
// cheapest to trust: a bot-protection marker, then the status, then the body.
func (c *Classifier) Classify(in Input) Verdict {
	body := in.Body
	if len(body) > c.opts.ScanLimit {
		body = body[:c.opts.ScanLimit]
	}
	host := hostOf(in.URL)
	// The words a reader sees are counted over the whole body when a check
	// needs them: a body cut at the scan limit leaves a lower bound, not a
	// count, and a page whose text starts past the cut is not a short one.
	// It is counted once and only when something asks.
	words, counted := 0, false
	visibleWords := func() int {
		if !counted {
			words, counted = len(strings.Fields(visibleText(in.Body))), true
		}
		return words
	}
	document := isDocument(in.ContentType)

	// The protection headers are read first: the interstitial a site serves
	// carries its own status, and that status is often one the error branch
	// below would take for the server's own error page.
	if protection := challengeProtection(in, body, visibleWords, document); protection != "" {
		return Verdict{Kind: KindChallenge, Reason: protection}
	}

	// The status is read before the media type: a 401 is a sign-in wall and a
	// 5xx an error document whatever the body is, and a JSON error answer is
	// still a document the crawl must not read the Link header of. Only the
	// body markers below need a document, because only a document has a title
	// and a heading to read them from.
	if in.StatusCode == http.StatusUnauthorized {
		return Verdict{Kind: KindLoginWall, Reason: "401"}
	}
	if isErrorStatus(in.StatusCode) {
		// Only a document a host serves for a name it does not have, or for a
		// server that failed, is a template a later 200 can be matched against:
		// a 400 or a 403 answers a request, and a page that answers the same
		// request with a 200 is not that host's missing page.
		if document && learnsTemplate(in.StatusCode) {
			c.learn(host, in, in.Body, KindError)
		}
		return Verdict{Kind: KindError, Reason: statusReason(in.StatusCode)}
	}

	// A body that is not a document is not a challenge or an error page: a
	// script or a JSON payload has no title and no heading, and reading one
	// for markers only produces verdicts about text that is not a page.
	if !document {
		return Verdict{Kind: KindPage, Reason: "not a document"}
	}

	// A page whose own title says it is not there is a soft 404 even the first
	// time it is seen; remembering it lets the next one be recognised from its
	// shape rather than its words. The words alone are not enough: a reference
	// page about 404s says the same thing, so the phrase has to be backed by a
	// second signal.
	if phrase := notFoundPhrase(body); phrase != "" && shortPage(visibleWords()) {
		c.learnFromBody(host, in, KindSoftNotFound)
		return Verdict{Kind: KindSoftNotFound, Reason: "not found page: " + phrase}
	}
	if phrase := errorPhrase(body); phrase != "" && shortErrorPage(visibleWords()) {
		c.learnFromBody(host, in, KindError)
		return Verdict{Kind: KindError, Reason: "error page: " + phrase}
	}
	if sample, ok := c.matchesTemplate(host, in, in.Body); ok {
		return Verdict{Kind: KindSoftNotFound, Reason: "error template of " + sample}
	}
	if loginWall(body) {
		return Verdict{Kind: KindLoginWall, Reason: "sign-in form"}
	}
	return Verdict{Kind: KindPage}
}

// isErrorStatus reports whether the status itself says the response is an error
// document rather than the page that was asked for. 401 is a sign-in wall and
// 429 is throttling, which the crawl answers with a backoff instead.
func isErrorStatus(status int) bool {
	if status == http.StatusUnauthorized || status == http.StatusTooManyRequests {
		return false
	}
	return status >= 400 && status <= 599
}

// learnsTemplate reports whether a status is one a host serves its error
// document with, rather than an answer about the request itself.
func learnsTemplate(status int) bool {
	return status == http.StatusNotFound || status == http.StatusGone || status >= 500
}

// statusReason names the status an error document answered with.
func statusReason(status int) string {
	if text := http.StatusText(status); text != "" {
		return text
	}
	return "status " + strconv.Itoa(status)
}

// maxNotFoundWords is how much text a missing page may carry and still be one.
// A reference page or a post about broken links is long, and its heading names
// 404 as its subject.
const maxNotFoundWords = 300

// maxErrorWords is how much text a page that carries an error template may
// have and still be the error itself. It is larger than a missing page's
// allowance because a framework error page carries a stack trace, and a
// traceback is long; past this the page is a document about the error, and its
// links are the site's.
const maxErrorWords = 1000

// shortPage reports whether the body carries little enough text to be the
// missing page itself rather than a page about one: the second signal a heading
// that names a missing page is backed by. A body that was cut at the scan limit
// is not short: the words left in it are a lower bound, not a count.
func shortPage(words int) bool {
	return words <= maxNotFoundWords
}

// shortErrorPage is shortPage for a page carrying an error template.
func shortErrorPage(words int) bool {
	return words <= maxErrorWords
}

// learnFromBody remembers a body the classifier recognised as an error by its
// words. A throttled or rejected answer is not a template: it answers this
// request, and a later 200 that looks like it is not the host's error page.
func (c *Classifier) learnFromBody(host string, in Input, kind Kind) {
	if learnsTemplate(in.StatusCode) || in.StatusCode < http.StatusBadRequest {
		c.learn(host, in, in.Body, kind)
	}
}

// learn remembers the body of an error document for its host, so a later
// response that carries the same document under a 2xx status is recognised
// even when its words do not name the error.
func (c *Classifier) learn(host string, in Input, body string, kind Kind) {
	fp, tokens := fingerprint(in.URL, body)
	if tokens < c.opts.MinTemplateTokens {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	templates := c.templatesLocked(host)
	for i := range templates.items {
		if templates.items[i].fp == fp {
			return
		}
	}
	if len(templates.items) >= c.opts.MaxTemplates {
		templates.items = templates.items[1:]
	}
	templates.items = append(templates.items, template{fp: fp, sample: in.URL, kind: kind})
}

// matchesTemplate reports whether body carries a document the host already
// served as an error.
func (c *Classifier) matchesTemplate(host string, in Input, body string) (string, bool) {
	// Most hosts never serve an error, and the fingerprint is built from every
	// token of the body: only a host that has a template is worth hashing.
	c.mu.Lock()
	_, known := c.hosts[host]
	c.mu.Unlock()
	if !known {
		return "", false
	}
	fp, tokens := fingerprint(in.URL, body)
	if tokens < c.opts.MinTemplateTokens {
		return "", false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	templates, ok := c.hosts[host]
	if !ok {
		return "", false
	}
	c.touchLocked(host)
	for i := range templates.items {
		if hammingDistance(fp, templates.items[i].fp) <= c.opts.HammingDistance {
			return templates.items[i].sample, true
		}
	}
	return "", false
}

// templatesLocked returns the template set of host, making room for a new host
// when the cache is full. The caller holds c.mu.
func (c *Classifier) templatesLocked(host string) *hostTemplates {
	if templates, ok := c.hosts[host]; ok {
		c.touchLocked(host)
		return templates
	}
	if len(c.hosts) >= c.opts.MaxHosts {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.hosts, oldest)
	}
	templates := &hostTemplates{}
	c.hosts[host] = templates
	c.order = append(c.order, host)
	return templates
}

// touchLocked marks host as the most recently seen, so a host that keeps
// answering is not the one evicted when the set is full. The caller holds c.mu.
func (c *Classifier) touchLocked(host string) {
	for i, seen := range c.order {
		if seen != host {
			continue
		}
		c.order = append(c.order[:i], c.order[i+1:]...)
		c.order = append(c.order, host)
		return
	}
}

// hostTemplates is what one host has taught the classifier.
type hostTemplates struct {
	items []template
}

// template is one error document of a host.
type template struct {
	fp     uint64
	sample string
	kind   Kind
}

// hostOf returns the host a URL belongs to, or the URL itself when it cannot be
// parsed, so two unparseable URLs are never treated as one host.
func hostOf(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			rest = rest[:j]
		}
		if rest != "" {
			return strings.ToLower(rest)
		}
	}
	return raw
}
