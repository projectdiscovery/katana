package common

import (
	"strings"
	"sync"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/engine/common/classify"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
)

// PageVerdict classifies a response: whether it is a page to crawl, an error
// document, a bot-protection interstitial or a sign-in wall. A response that
// carries no body or no status is a page, because nothing is known against it.
func (s *Shared) PageVerdict(req *navigation.Request, resp *navigation.Response) classify.Verdict {
	if s.pageClassifier == nil || req == nil || resp == nil {
		return classify.Verdict{Kind: classify.KindPage}
	}
	url := req.URL
	if resp.Resp != nil && resp.Resp.Request != nil && resp.Resp.Request.URL != nil {
		url = resp.Resp.Request.URL.String()
	}
	status := resp.StatusCode
	if resp.DocumentStatus > 0 {
		// a redirect records its own status on the response the crawl reports,
		// and the document behind it is the one classified
		status = resp.DocumentStatus
	}
	return s.pageClassifier.Classify(classify.Input{
		URL:         url,
		StatusCode:  status,
		ContentType: contentType(resp),
		Header:      responseHeader(resp),
		Body:        resp.Body,
	})
}

// contentType is the Content-Type of resp under whatever spelling its engine
// stored the header with: the standard engine keeps net/http's canonical
// names, the hybrid engine the lower-case ones of the protocol. The lower-case
// spelling is read first, then the canonical one, then any other spelling, so
// a response carrying both keeps the value the lower-case lookup gave.
func contentType(resp *navigation.Response) string {
	if value, ok := resp.Headers["content-type"]; ok {
		return value
	}
	if value, ok := resp.Headers["Content-Type"]; ok {
		return value
	}
	for name, value := range resp.Headers {
		if strings.EqualFold(name, "Content-Type") {
			return value
		}
	}
	return ""
}

// SkipPageParse reports whether the body of resp is an error document or a
// challenge page, whose links belong to the error template rather than to the
// site. The response is still reported: the URL was requested, it just has
// nothing to hand the crawl.
func (s *Shared) SkipPageParse(req *navigation.Request, resp *navigation.Response) bool {
	return s.skipVerdict(req, resp, s.PageVerdict(req, resp))
}

// skipVerdict is SkipPageParse for a caller that already holds the verdict.
func (s *Shared) skipVerdict(req *navigation.Request, resp *navigation.Response, verdict classify.Verdict) bool {
	skip, wsdlOnly := s.PageParsePlan(req, resp, verdict)
	return skip && !wsdlOnly
}

// PageParsePlan says how much of resp is left to parse. An error document, a
// soft 404 and a challenge page have no links of their own, so nothing of them
// is parsed. The one exception is an unqueried .asmx or .svc answer: its ?wsdl
// probe is built from the URL rather than from the body, so the probe a 200 or
// 5xx answer still builds survives, and only that request does.
//
// A sign-in wall is different: its links are the site's, but its form is the
// wall itself, so the response is marked for the parser and the form dropped.
func (s *Shared) PageParsePlan(req *navigation.Request, resp *navigation.Response, verdict classify.Verdict) (skip, wsdlOnly bool) {
	if resp != nil {
		resp.SkipForms = verdict.SkipForms()
		if verdict.SkipForms() {
			// A sign-in page's form is the wall itself, not something the crawl
			// found: it is neither submitted nor written out. The parser reads
			// the form from the document rather than from resp.Forms, so it
			// has to be told as well.
			resp.Forms = nil
		}
	}
	// A page no verdict skipped is parsed in full: the probe soapServiceParser
	// builds on a 200 is already among its links, and a service help page's
	// operation links are links the site made. Only a page the classifier took
	// for an error document or a challenge has nothing to hand the crawl but
	// the probe, which is built from the URL rather than from the body.
	if !verdict.SkipParse() {
		return false, false
	}
	if isUnqueriedService(resp) {
		return true, true
	}
	return true, false
}

// isUnqueriedService reports whether resp answered a .asmx or .svc URL that has
// not been asked for its WSDL yet.
func isUnqueriedService(resp *navigation.Response) bool {
	if resp == nil || resp.Resp == nil || resp.Resp.Request == nil || resp.Resp.Request.URL == nil {
		return false
	}
	requestURL := resp.Resp.Request.URL
	return requestURL.RawQuery == "" && utils.IsSOAPServicePath(requestURL.Path)
}

// warnPageVerdict tells the user once per host and kind that the host's pages
// are not being parsed, so a crawl that stops growing has a stated reason.
func (s *Shared) warnPageVerdict(host string, verdict classify.Verdict) {
	if s.pageWarned == nil {
		return
	}
	key := host + "\x00" + verdict.Kind.String()
	if _, seen := s.pageWarned.LoadOrStore(key, struct{}{}); seen {
		return
	}
	gologger.Info().Msgf("%s answers with %s (%s): its pages are reported, their links are not followed", host, verdict.Kind, verdict.Reason)
}

// responseHeader rebuilds the header of a response. The engines hand the header
// over as a flattened map, and the hybrid engine keeps the names as the browser
// reports them, so the classifier gets a real http.Header back.
func responseHeader(resp *navigation.Response) map[string][]string {
	if resp.Resp != nil && len(resp.Resp.Header) > 0 {
		return resp.Resp.Header
	}
	header := make(map[string][]string, len(resp.Headers))
	for name, value := range resp.Headers {
		if value == "" {
			continue
		}
		header[name] = strings.Split(value, ", ")
	}
	return header
}

// pageWarnedOnce is the map a Shared keeps its page warnings in, created with
// the classifier so a crawler that classifies nothing keeps no map.
func newPageWarningMap() *sync.Map {
	return &sync.Map{}
}
