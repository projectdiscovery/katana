package parser

import (
	"context"
	"encoding/json"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/decider"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/katana/pkg/utils/destructive"
	stringsutil "github.com/projectdiscovery/utils/strings"
	urlutil "github.com/projectdiscovery/utils/url"
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// responseParserFunc is a function that parses the document returning
// new navigation items or requests for the crawler.
type ResponseParserFunc func(resp *navigation.Response) []*navigation.Request

type Parser []responseParser

type responseParserType int

const (
	headerParser responseParserType = iota + 1
	bodyParser
	contentParser
)

type responseParser struct {
	parserType responseParserType
	parserFunc ResponseParserFunc
}

func NewResponseParser() *Parser {
	return &Parser{
		// Header based parsers
		{headerParser, headerContentLocationParser},
		{headerParser, headerLinkParser},
		{headerParser, headerRefreshParser},
		{headerParser, headerReportingParser},

		// Body based parsers
		{bodyParser, bodyATagParser},
		{bodyParser, bodyLinkHrefTagParser},
		{bodyParser, bodyImportMapParser},
		{bodyParser, bodySpeculationRulesParser},
		{bodyParser, bodyBackgroundTagParser},
		{bodyParser, bodyAudioTagParser},
		{bodyParser, bodyAppletTagParser},
		{bodyParser, bodyImgTagParser},
		{bodyParser, bodyObjectTagParser},
		{bodyParser, bodySvgTagParser},
		{bodyParser, bodyTableTagParser},
		{bodyParser, bodyVideoTagParser},
		{bodyParser, bodyPictureTagParser},
		{bodyParser, bodyBlockquoteCiteTagParser},
		{bodyParser, bodyMapAreaTagParser},
		{bodyParser, bodyBaseHrefTagParser},
		{bodyParser, bodyImportImplementationTagParser},
		{bodyParser, bodyEmbedTagParser},
		{bodyParser, bodyFrameTagParser},
		{bodyParser, bodyIframeTagParser},
		{bodyParser, bodyInputSrcTagParser},
		{bodyParser, bodyIsindexActionTagParser},
		{bodyParser, bodyScriptSrcTagParser},
		{bodyParser, bodyMetaContentTagParser},
		{bodyParser, bodyHtmlManifestTagParser},
		{bodyParser, bodyHtmlDoctypeTagParser},
		{bodyParser, bodyHtmxAttrParser},
		{bodyParser, bodyLazyResourceParser},
		{bodyParser, bodyCiteTagParser},
		{bodyParser, bodySvgReferenceParser},
		{bodyParser, bodyBgsoundTagParser},
		{bodyParser, bodyCSSURLParser},
		{bodyParser, bodyEventHandlerParser},
		{bodyParser, bodySocialMetaParser},

		// custom field regex parser
		{bodyParser, customFieldRegexParser},

		// API description parsers
		{contentParser, openAPISpecParser},
		{contentParser, wsdlParser},
		// reads only the URL, so it runs on a service that answers with no body
		{headerParser, soapServiceParser},

		// WebSocket endpoints in page and script content
		{contentParser, webSocketURLParser},
	}
}

// parseResponse runs the response parsers on the navigation response
func (p *Parser) ParseResponse(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	return p.parseResponse(resp, 0)
}

// parseResponse parses one document, and the inline documents its iframes carry
// in srcdoc, which nest up to maxSrcDocNesting deep.
func (p *Parser) parseResponse(resp *navigation.Response, srcDocDepth int) (navigationRequests []*navigation.Request) {
	resp = withDocumentBase(resp)
	for _, parser := range *p {
		switch {
		// the header parsers describe the response itself, and an inline
		// document has no response of its own: it is carried by the page's
		case parser.parserType == headerParser && resp.Resp != nil && srcDocDepth == 0:
			navigationRequests = appendFiltered(navigationRequests, parser.parserFunc(resp))
		case parser.parserType == bodyParser && resp.Reader != nil:
			navigationRequests = appendFiltered(navigationRequests, parser.parserFunc(resp))
		case parser.parserType == contentParser && len(resp.Body) > 0:
			navigationRequests = appendFiltered(navigationRequests, parser.parserFunc(resp))
		}
	}
	return append(navigationRequests, p.parseSrcDocFrames(resp, srcDocDepth)...)
}

// maxSrcDocNesting bounds how deep the inline documents of iframes are read.
// An srcdoc attribute holds a whole HTML document, which can hold an iframe
// with an srcdoc of its own; the limit stops a page that nests them.
const maxSrcDocNesting = 5

// parseSrcDocFrames reads the links of the inline documents that iframes carry
// in their srcdoc attribute. The attribute is a document, not a reference: it
// used to be handed to the endpoint expressions as if it were a script, so a
// link such as <a href="/admin"> or an image at logo.png was missed, and a path
// with a dot in its last segment came back cut at the dot.
func (p *Parser) parseSrcDocFrames(resp *navigation.Response, srcDocDepth int) (navigationRequests []*navigation.Request) {
	if srcDocDepth >= maxSrcDocNesting || resp == nil || resp.Reader == nil || resp.Resp == nil || resp.Resp.Request == nil {
		return nil
	}
	resp.Reader.Find("iframe[srcdoc]").Each(func(i int, item *goquery.Selection) {
		srcDoc, ok := item.Attr("srcdoc")
		if !ok || strings.TrimSpace(srcDoc) == "" {
			return
		}
		reader, err := goquery.NewDocumentFromReader(strings.NewReader(srcDoc))
		if err != nil {
			return
		}
		// an inline document has no url of its own: its references resolve
		// against the page that carries it, exactly as they do in a browser, and
		// a <base> of its own resolves against that page's base
		inline := *resp
		inline.Reader = reader
		inline.Body = srcDoc
		if base := srcDocBase(resp, reader); base != nil {
			ctx := context.WithValue(inline.Resp.Request.Context(), documentBaseKey{}, base)
			httpResp := *inline.Resp
			httpResp.Request = inline.Resp.Request.WithContext(ctx)
			inline.Resp = &httpResp
		}
		// custom fields describe the page, whose body and headers the top-level
		// parse already matched: a carrier from the inline copy repeats it
		for _, request := range p.parseResponse(&inline, srcDocDepth+1) {
			if len(request.CustomFields) == 0 {
				navigationRequests = append(navigationRequests, request)
			}
		}
	})
	return
}

// appendFiltered filters navigation requests and appends valid ones to the slice
func appendFiltered(existing []*navigation.Request, new []*navigation.Request) []*navigation.Request {
	for _, req := range new {
		if isValidNavigationRequest(req) {
			existing = append(existing, req)
		}
	}
	return existing
}

func isValidNavigationRequest(req *navigation.Request) bool {
	if req == nil {
		return false
	}
	url := strings.TrimSpace(req.URL)
	if url == "" {
		return false
	}
	lc := strings.ToLower(url)
	return !strings.HasPrefix(lc, "data:") &&
		!strings.HasPrefix(lc, "mailto:") &&
		!strings.HasPrefix(lc, "javascript:") &&
		!strings.HasPrefix(lc, "vbscript:")
}

// documentBaseKey is the request context key holding the base URL of the
// document being parsed.
type documentBaseKey struct{}

// withDocumentBase returns a copy of resp whose request context carries the
// document base URL, so it is found once per parse rather than per reference.
func withDocumentBase(resp *navigation.Response) *navigation.Response {
	if resp == nil || resp.Resp == nil || resp.Resp.Request == nil || resp.Reader == nil {
		return resp
	}
	// a document read inside another one, such as the srcdoc of an iframe, has
	// no base of its own: it resolves against the base of the page that carries
	// it, which is already in the context
	if _, ok := resp.Resp.Request.Context().Value(documentBaseKey{}).(*url.URL); ok {
		return resp
	}
	ctx := context.WithValue(resp.Resp.Request.Context(), documentBaseKey{}, findDocumentBase(resp))
	httpResp := *resp.Resp
	httpResp.Request = resp.Resp.Request.WithContext(ctx)
	parsed := *resp
	parsed.Resp = &httpResp
	// the bytes of a script or stylesheet are not an HTML document
	if !isScriptOrStyleResponse(resp) {
		parsed.Reader = withNoscriptContent(resp.Reader)
	}
	return &parsed
}

// withNoscriptContent returns doc with the markup of each <noscript> parsed
// into elements. An HTML parser with scripting on, as browsers and
// x/net/html are, keeps that markup as text, so the links a site offers
// browsers without JavaScript are not elements the tag parsers can find.
// The document is copied only when it has such markup.
func withNoscriptContent(doc *goquery.Document) *goquery.Document {
	withMarkup := doc.Find("noscript").FilterFunction(func(_ int, s *goquery.Selection) bool {
		return noscriptHasMarkup(s)
	})
	if withMarkup.Length() == 0 {
		return doc
	}
	expanded := goquery.CloneDocument(doc)
	expanded.Find("noscript").Each(func(_ int, s *goquery.Selection) {
		node := s.Get(0)
		if node.Parent == nil || node.Parent.Type != html.ElementNode || !noscriptHasMarkup(s) {
			return
		}
		context := node.Parent
		if context.DataAtom == atom.Head {
			// a head context drops body elements such as <img> and <a>
			context = &html.Node{Type: html.ElementNode, Data: "body", DataAtom: atom.Body}
		}
		// goquery's ReplaceWithHtml panics on markup the parser rejects, such
		// as nesting past its depth limit; that markup stays text instead
		nodes, err := html.ParseFragment(strings.NewReader(s.Text()), context)
		if err != nil {
			return
		}
		for _, n := range nodes {
			markNoscriptNode(n)
			node.Parent.InsertBefore(n, node)
		}
		node.Parent.RemoveChild(node)
	})
	return expanded
}

// noscriptAttr marks the elements read out of a <noscript>, which a browser
// with scripting on never builds
const noscriptAttr = "data-katana-noscript"

// markNoscriptNode marks n and the elements below it as read out of a noscript
func markNoscriptNode(n *html.Node) {
	if n.Type == html.ElementNode {
		n.Attr = append(n.Attr, html.Attribute{Key: noscriptAttr})
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		markNoscriptNode(c)
	}
}

// fromNoscriptOfOtherForm reports whether a form control was read out of a
// noscript and does not belong to a form read out of one as well. It is not
// part of the form around the noscript: a browser with scripting on never
// builds it, so it changes neither the data set, the submitter nor the method.
func fromNoscriptOfOtherForm(item *goquery.Selection) bool {
	if _, ok := item.Attr(noscriptAttr); !ok {
		return false
	}
	_, inForm := item.Closest("form").Attr(noscriptAttr)
	return !inForm
}

// noscriptHasMarkup reports whether the parser kept the content of a
// <noscript> as text. Inside <svg> or <math> its children are already
// elements and are left as they are.
func noscriptHasMarkup(s *goquery.Selection) bool {
	return s.Children().Length() == 0 && strings.TrimSpace(s.Text()) != ""
}

// documentBase returns the URL that references in the HTML of resp resolve
// against.
func documentBase(resp *navigation.Response) *url.URL {
	if base, ok := resp.Resp.Request.Context().Value(documentBaseKey{}).(*url.URL); ok {
		return base
	}
	return findDocumentBase(resp)
}

// findDocumentBase returns the href of the first <base> element in the
// document, resolved against the request URL. It returns the request URL when
// there is no such element, when its href is not a usable http or https URL,
// and for standalone JavaScript and CSS, whose bytes are not an HTML document.
func findDocumentBase(resp *navigation.Response) *url.URL {
	requestURL := resp.Resp.Request.URL
	if resp.Reader == nil || isScriptOrStyleResponse(resp) {
		return requestURL
	}
	for _, node := range resp.Reader.Nodes {
		href, ok := firstBaseHref(node)
		if !ok {
			continue
		}
		base, err := url.Parse(resp.DocumentURL(href))
		if err != nil || base.Hostname() == "" || (base.Scheme != "http" && base.Scheme != "https") {
			return requestURL
		}
		return base
	}
	return requestURL
}

// srcDocBase returns the base the references of an inline document resolve
// against: its own <base> resolved against the base of the page that carries it,
// or that page's base when it has none.
func srcDocBase(parent *navigation.Response, reader *goquery.Document) *url.URL {
	inherited := documentBase(parent)
	if reader == nil {
		return inherited
	}
	for _, node := range reader.Nodes {
		href, ok := firstBaseHref(node)
		if !ok {
			continue
		}
		reference, err := url.Parse(href)
		if err != nil {
			return inherited
		}
		base := inherited.ResolveReference(reference)
		if base.Hostname() == "" || (base.Scheme != "http" && base.Scheme != "https") {
			return inherited
		}
		return base
	}
	return inherited
}

// firstBaseHref returns the href of the first HTML <base> element with one,
// in tree order, skipping template contents.
func firstBaseHref(node *html.Node) (string, bool) {
	if node.Type == html.ElementNode && node.Namespace == "" {
		switch node.DataAtom {
		case atom.Template:
			return "", false
		case atom.Base:
			for _, attr := range node.Attr {
				if attr.Namespace == "" && attr.Key == "href" {
					return attr.Val, true
				}
			}
		}
	}
	for child := node.FirstChild; child != nil; child = child.NextSibling {
		if href, ok := firstBaseHref(child); ok {
			return href, true
		}
	}
	return "", false
}

// isScriptOrStyleResponse reports whether resp is a JavaScript or CSS file.
func isScriptOrStyleResponse(resp *navigation.Response) bool {
	contentType := strings.ToLower(resp.Resp.Header.Get("Content-Type"))
	return stringsutil.HasSuffixAny(strings.ToLower(resp.Resp.Request.URL.Path), ".js", ".css") ||
		isJavaScriptContentType(contentType) || strings.Contains(contentType, "text/css")
}

// documentResponse returns resp with its request URL replaced by the document
// base URL, for resolving references found in the HTML.
func documentResponse(resp *navigation.Response) *navigation.Response {
	base := documentBase(resp)
	if base == resp.Resp.Request.URL {
		return resp
	}
	rebased := *resp
	rebased.Resp = &http.Response{Request: &http.Request{URL: base}}
	return &rebased
}

// documentURL resolves a reference found in the HTML of resp against the
// document base URL. A URL a script built must use scriptRequest instead,
// because its query goes out as UTF-8 rather than in the page's charset.
func documentURL(path string, resp *navigation.Response) string {
	return documentResponse(resp).DocumentURL(path)
}

// newDocumentRequest returns a navigation request for a reference found in
// the HTML of resp, resolved against the document base URL. A URL a script
// built must use newScriptRequest instead, because a browser writes its query
// as UTF-8 whatever the charset of the page it was found on.
func newDocumentRequest(path, tag, attribute string, resp *navigation.Response) *navigation.Request {
	return navigation.NewNavigationRequestURLFromResponse(path, resp.Resp.Request.URL.String(), tag, attribute, documentResponse(resp))
}

// newScriptRequest returns a navigation request for a URL a script built, such
// as a fetch() target mined from a script, whose query a browser sends as UTF-8
// whatever the charset of the page the script came from.
func newScriptRequest(path, tag, attribute string, resp *navigation.Response) *navigation.Request {
	return navigation.NewScriptNavigationRequestURL(path, resp.Resp.Request.URL.String(), tag, attribute, documentResponse(resp))
}

// -------------------------------------------------------------------------
// Begin Header based parsers
// -------------------------------------------------------------------------

// headerContentLocationParser parsers Content-Location header from response
func headerContentLocationParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	header := resp.Resp.Header.Get("Content-Location")
	if header == "" {
		return
	}
	navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(header, resp.Resp.Request.URL.String(), "header", "content-location", resp))
	return
}

// headerLinkParser parsers Link header from response
func headerLinkParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	// a response may carry several Link header fields, each with several links
	for _, header := range resp.Resp.Header.Values("Link") {
		for _, value := range utils.ParseLinkTag(header) {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(value, resp.Resp.Request.URL.String(), "header", "link", resp))
		}
	}
	return
}

// headerLocationParser parsers Location header from response
func headerLocationParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	header := resp.Resp.Header.Get("Location")
	if header == "" {
		return
	}
	navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(header, resp.Resp.Request.URL.String(), "header", "location", resp))
	return
}

// headerRefreshParser parsers Refresh header from response
func headerRefreshParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	header := resp.Resp.Header.Get("Refresh")
	if header == "" {
		return
	}
	values := utils.ParseRefreshTag(header)
	if values == "" {
		return
	}
	navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(values, resp.Resp.Request.URL.String(), "header", "refresh", resp))
	return
}

// headerReportingParser parses the endpoints that browsers send CSP
// violation and other reports to
func headerReportingParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	add := func(values []string, attribute string) {
		for _, value := range values {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(value, resp.Resp.Request.URL.String(), "header", attribute, resp))
		}
	}
	for _, name := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		for _, header := range resp.Resp.Header.Values(name) {
			add(utils.ParseCSPReportURIs(header), strings.ToLower(name))
		}
	}
	for _, header := range resp.Resp.Header.Values("Report-To") {
		add(utils.ParseReportToURLs(header), "report-to")
	}
	for _, header := range resp.Resp.Header.Values("Reporting-Endpoints") {
		add(utils.ParseReportingEndpoints(header), "reporting-endpoints")
	}
	return
}

// -------------------------------------------------------------------------
// Begin Body based parsers
// -------------------------------------------------------------------------

// bodyATagParser parses A tag from response
func bodyATagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("a").Each(func(i int, item *goquery.Selection) {
		href, ok := item.Attr("href")
		if ok && href != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(href, "a", "href", resp))
		}
		if ping, ok := item.Attr("ping"); ok {
			navigationRequests = append(navigationRequests, pingRequests(ping, "a", resp)...)
		}
	})
	return
}

// bodyLinkHrefTagParser parses link tag from response
func bodyLinkHrefTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("link[href], link[imagesrcset]").Each(func(i int, item *goquery.Selection) {
		href, ok := item.Attr("href")
		if ok && href != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(href, "link", "href", resp))
		}
		if imageSrcSet, ok := item.Attr("imagesrcset"); ok && imageSrcSet != "" {
			for _, value := range utils.ParseSRCSetTag(imageSrcSet) {
				navigationRequests = append(navigationRequests, newDocumentRequest(value, "link", "imagesrcset", resp))
			}
		}
	})
	return
}

// bodyImportMapParser reads the module URLs an import map names. A module
// imported by a bare name, such as import "app", is only ever fetched through
// the map, so no link or script src on the page points to it.
func bodyImportMapParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("script[type]").Each(func(i int, item *goquery.Selection) {
		scriptType, _ := item.Attr("type")
		if !strings.EqualFold(strings.Trim(scriptType, " \t\n\f\r"), "importmap") {
			return
		}
		// read loosely: a browser skips an entry of the wrong type and keeps
		// its siblings, so one bad entry must not hide the rest
		var importMap struct {
			Imports   map[string]any `json:"imports"`
			Scopes    map[string]any `json:"scopes"`
			Integrity map[string]any `json:"integrity"`
		}
		if decodeLoosely(item.Text(), &importMap) != nil {
			return
		}
		specifiers := []any{importMap.Imports}
		for _, scope := range importMap.Scopes {
			specifiers = append(specifiers, scope)
		}
		for _, mapping := range specifiers {
			mapping, _ := mapping.(map[string]any)
			for _, target := range mapping {
				if target, ok := target.(string); ok && target != "" {
					navigationRequests = append(navigationRequests, newScriptRequest(target, "script", "importmap", resp))
				}
			}
		}
		for target, hash := range importMap.Integrity {
			if _, ok := hash.(string); ok && target != "" {
				navigationRequests = append(navigationRequests, newScriptRequest(target, "script", "importmap", resp))
			}
		}
	})
	return
}

// decodeLoosely decodes JSON into v, keeping numbers as text: a number no
// float64 holds, such as 1e400, would otherwise fail the whole document over a
// field that is never read.
func decodeLoosely(text string, v any) error {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber()
	return decoder.Decode(v)
}

// bodySpeculationRulesParser reads the URLs a page asks the browser to
// prefetch or prerender. Only list rules name URLs; document rules hold
// patterns over the links already on the page.
func bodySpeculationRulesParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("script[type]").Each(func(i int, item *goquery.Selection) {
		scriptType, _ := item.Attr("type")
		if !strings.EqualFold(strings.Trim(scriptType, " \t\n\f\r"), "speculationrules") {
			return
		}
		// read loosely, as a browser keeps the valid rules next to a bad one
		var rules struct {
			Prefetch  []any `json:"prefetch"`
			Prerender []any `json:"prerender"`
		}
		if decodeLoosely(item.Text(), &rules) != nil {
			return
		}
		for _, rule := range append(rules.Prefetch, rules.Prerender...) {
			rule, _ := rule.(map[string]any)
			urls, _ := rule["urls"].([]any)
			for _, target := range urls {
				if target, ok := target.(string); ok && target != "" {
					navigationRequests = append(navigationRequests, newScriptRequest(target, "script", "speculationrules", resp))
				}
			}
		}
	})
	return
}

// bodyEmbedTagParser parses Embed tag from response
func bodyEmbedTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("embed[src]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "embed", "src", resp))
		}
	})
	return
}

// bodyFrameTagParser parses frame tag from response
func bodyFrameTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("frame[src]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "frame", "src", resp))
		}
	})
	return
}

// bodyIframeTagParser parses iframe tag from response
func bodyIframeTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("iframe").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "iframe", "src", resp))
		}
	})
	return
}

// bodyInputSrcTagParser parses input image src and srcset tags from response
func bodyInputSrcTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("input[type='image' i]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "input-image", "src", resp))
		}
		srcSet, ok := item.Attr("srcset")
		if ok && srcSet != "" {
			for _, value := range utils.ParseSRCSetTag(srcSet) {
				navigationRequests = append(navigationRequests, newDocumentRequest(value, "input-image", "srcset", resp))
			}
		}
	})
	return
}

// bodyIsindexActionTagParser parses isindex action tag from response
func bodyIsindexActionTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("isindex[action]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("action")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "isindex", "action", resp))
		}
	})
	return
}

// bodyScriptSrcTagParser parses script src tag from response
func bodyScriptSrcTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("script[src]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "script", "src", resp))
		}
	})
	return
}

// bodyBackgroundTagParser parses body background tag from response
func bodyBackgroundTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("body[background]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("background")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "body", "background", resp))
		}
	})
	return
}

// bodyAudioTagParser parses body audio tag from response
func bodyAudioTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("audio").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "audio", "src", resp))
		}
		item.Find("source").Each(func(i int, s *goquery.Selection) {
			src, ok := s.Attr("src")
			if ok && src != "" {
				navigationRequests = append(navigationRequests, newDocumentRequest(src, "audio", "source", resp))
			}
			srcSet, ok := s.Attr("srcset")
			if ok && srcSet != "" {
				for _, value := range utils.ParseSRCSetTag(srcSet) {
					navigationRequests = append(navigationRequests, newDocumentRequest(value, "audio", "sourcesrcset", resp))
				}
			}
		})
		item.Find("track").Each(func(i int, s *goquery.Selection) {
			if src, ok := s.Attr("src"); ok && src != "" {
				navigationRequests = append(navigationRequests, newDocumentRequest(src, "audio", "track-src", resp))
			}
		})
	})
	return
}

// bodyAppletTagParser parses body applet tag from response
func bodyAppletTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("applet").Each(func(i int, item *goquery.Selection) {
		archive, ok := item.Attr("archive")
		if ok && archive != "" {
			// the archive attribute is a space-separated list of URIs
			for _, value := range strings.Fields(archive) {
				navigationRequests = append(navigationRequests, newDocumentRequest(value, "applet", "archive", resp))
			}
		}
		srcCodebase, ok := item.Attr("codebase")
		if ok && srcCodebase != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(srcCodebase, "applet", "codebase", resp))
		}
	})
	return
}

// bodyImgTagParser parses Img tag from response
func bodyImgTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("img").Each(func(i int, item *goquery.Selection) {
		srcDynsrc, ok := item.Attr("dynsrc")
		if ok && srcDynsrc != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(srcDynsrc, "img", "dynsrc", resp))
		}
		srcLongdesc, ok := item.Attr("longdesc")
		if ok && srcLongdesc != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(srcLongdesc, "img", "longdesc", resp))
		}
		srcLowsrc, ok := item.Attr("lowsrc")
		if ok && srcLowsrc != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(srcLowsrc, "img", "lowsrc", resp))
		}
		src, ok := item.Attr("src")
		// TODO: Add data:uri/data:image parsing
		if ok && src != "" && src != "#" && !strings.HasPrefix(src, "data:") {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "img", "src", resp))
		}
		srcSet, ok := item.Attr("srcset")
		if ok && srcSet != "" {
			for _, value := range utils.ParseSRCSetTag(srcSet) {
				navigationRequests = append(navigationRequests, newDocumentRequest(value, "img", "srcset", resp))
			}
		}
	})
	return
}

// bodyObjectTagParser parses object tag from response
func bodyObjectTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("object").Each(func(i int, item *goquery.Selection) {
		srcData, ok := item.Attr("data")
		if ok && srcData != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(srcData, "src", "data", resp))
		}
		srcCodebase, ok := item.Attr("codebase")
		if ok && srcCodebase != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(srcCodebase, "src", "codebase", resp))
		}
		item.Find("param").Each(func(i int, s *goquery.Selection) {
			srcValue, ok := s.Attr("value")
			if ok && srcValue != "" {
				navigationRequests = append(navigationRequests, newDocumentRequest(srcValue, "src", "value", resp))
			}
		})
	})
	return
}

// bodySvgTagParser parses svg tag from response
func bodySvgTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("svg").Each(func(i int, item *goquery.Selection) {
		item.Find("image").Each(func(i int, s *goquery.Selection) {
			hrefData, ok := s.Attr("href")
			if ok && hrefData != "" {
				navigationRequests = append(navigationRequests, newDocumentRequest(hrefData, "svg", "image-href", resp))
			}
		})
		item.Find("script").Each(func(i int, s *goquery.Selection) {
			hrefData, ok := s.Attr("href")
			if ok && hrefData != "" {
				navigationRequests = append(navigationRequests, newDocumentRequest(hrefData, "svg", "script-href", resp))
			}
		})
	})
	return
}

// bodyTableTagParser parses table tag from response
func bodyTableTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("table").Each(func(i int, item *goquery.Selection) {
		srcData, ok := item.Attr("background")
		if ok && srcData != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(srcData, "table", "background", resp))
		}
		item.Find("td").Each(func(i int, s *goquery.Selection) {
			srcValue, ok := s.Attr("background")
			if ok && srcValue != "" {
				navigationRequests = append(navigationRequests, newDocumentRequest(srcValue, "table", "td-background", resp))
			}
		})
	})
	return
}

// bodyVideoTagParser parses video tag from response
func bodyVideoTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("video").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "video", "src", resp))
		}
		srcData, ok := item.Attr("poster")
		if ok && srcData != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(srcData, "video", "poster", resp))
		}
		item.Find("track").Each(func(i int, s *goquery.Selection) {
			srcValue, ok := s.Attr("src")
			if ok && srcValue != "" {
				navigationRequests = append(navigationRequests, newDocumentRequest(srcValue, "video", "track-src", resp))
			}
		})
		navigationRequests = append(navigationRequests, mediaSourceRequests(item, "video", resp)...)
	})
	return
}

// bodyPictureTagParser parses the source elements of a picture tag from
// response. The img fallback inside the picture is handled by the img parser.
func bodyPictureTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("picture").Each(func(i int, item *goquery.Selection) {
		navigationRequests = append(navigationRequests, mediaSourceRequests(item, "picture", resp)...)
	})
	return
}

// mediaSourceRequests returns requests for the source children of a media
// container (video or picture): their src and srcset attributes.
func mediaSourceRequests(container *goquery.Selection, tag string, resp *navigation.Response) (navigationRequests []*navigation.Request) {
	container.Find("source").Each(func(i int, s *goquery.Selection) {
		if src, ok := s.Attr("src"); ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, tag, "source", resp))
		}
		if srcSet, ok := s.Attr("srcset"); ok && srcSet != "" {
			for _, value := range utils.ParseSRCSetTag(srcSet) {
				navigationRequests = append(navigationRequests, newDocumentRequest(value, tag, "sourcesrcset", resp))
			}
		}
	})
	return
}

// bodyBlockquoteCiteTagParser parses blockquote cite tags from the response
func bodyBlockquoteCiteTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("blockquote[cite]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("cite")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "blockquote", "cite", resp))
		}
	})
	return
}

// pingRequests returns one request per URL in a ping attribute. Per the HTML
// standard ping holds an unordered set of space-separated URLs, so the value
// is split on ASCII whitespace rather than resolved as a single URL.
func pingRequests(ping, tag string, resp *navigation.Response) (navigationRequests []*navigation.Request) {
	for _, value := range strings.FieldsFunc(ping, isASCIIWhitespace) {
		navigationRequests = append(navigationRequests, newDocumentRequest(value, tag, "ping", resp))
	}
	return
}

// isASCIIWhitespace reports whether r is one of the HTML space characters
// (tab, line feed, form feed, carriage return, space) that separate URLs in
// a ping attribute.
func isASCIIWhitespace(r rune) bool {
	switch r {
	case '\t', '\n', '\f', '\r', ' ':
		return true
	}
	return false
}

// bodyMapAreaTagParser parses map area href and ping attributes from response
func bodyMapAreaTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("area").Each(func(i int, item *goquery.Selection) {
		href, ok := item.Attr("href")
		if ok && href != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(href, "area", "href", resp))
		}
		if ping, ok := item.Attr("ping"); ok {
			navigationRequests = append(navigationRequests, pingRequests(ping, "area", resp)...)
		}
	})
	return
}

// bodyBaseHrefTagParser parses base href tag from response
func bodyBaseHrefTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("base[href]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("href")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "base", "href", resp))
		}
	})
	return
}

// bodyImportImplementationTagParser parses import implementation tag from response
func bodyImportImplementationTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("import[implementation]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("implementation")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "import", "implementation", resp))
		}
	})
	return
}

// formEncoding canonicalizes a form's enctype to the encoding the body is
// written in. A browser understands three of them and sends a form urlencoded
// for any other value.
func formEncoding(encType string) string {
	mediaType := encType
	if i := strings.IndexByte(mediaType, ';'); i >= 0 {
		mediaType = mediaType[:i]
	}
	switch strings.ToLower(strings.TrimSpace(mediaType)) {
	case "text/plain":
		return "text/plain"
	case "multipart/form-data":
		return "multipart/form-data"
	default:
		return "application/x-www-form-urlencoded"
	}
}

// formDataSet collects the entries of a simulated form submission and encodes
// them in the encoding the form declares. The encoding is picked once, from the
// method and the enctype, so a text/plain form is not sent as a urlencoded body.
type formDataSet struct {
	post      bool
	encoding  string
	encType   string
	values    *urlutil.OrderedParams
	multipart *multipart.Writer
	textPlain []string
	charset   string
	buf       strings.Builder
}

func newFormDataSet(method, encType string) *formDataSet {
	encoding := formEncoding(encType)
	set := &formDataSet{post: method == http.MethodPost, encoding: encoding, encType: encType}
	set.values = urlutil.NewOrderedParams()
	set.values.IncludeEquals = true
	// the header carries the form's own enctype when it is one a browser
	// understands, and the urlencoded default otherwise
	if encoding == "application/x-www-form-urlencoded" && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(encType)), encoding) {
		set.encType = encoding
	}
	if set.post && encoding == "multipart/form-data" {
		set.multipart = multipart.NewWriter(&set.buf)
	}
	return set
}

// isTextPlain reports whether the body is sent as text/plain, which writes the
// entries as plain lines instead of a urlencoded query
func (set *formDataSet) isTextPlain() bool {
	return set.post && set.encoding == "text/plain"
}

// set adds an entry, replacing any earlier value under the same name, as the
// form data set keeps one value per control name
func (set *formDataSet) set(key, value string) {
	set.write(key, value, true)
}

// add appends an entry without replacing an existing value under that name,
// which is how an activated submit button contributes its own pair
func (set *formDataSet) add(key, value string) {
	set.write(key, value, false)
}

func (set *formDataSet) write(key, value string, replace bool) {
	if key == "" {
		return
	}
	// a multipart or text/plain body carries the bytes themselves, so the
	// conversion to the submission charset happens here; a urlencoded data set
	// is converted once it has been escaped, in encode
	if set.multipart != nil || set.isTextPlain() {
		key = navigation.TextInCharset(key, set.charset)
		value = navigation.TextInCharset(value, set.charset)
	}
	switch {
	case set.multipart != nil:
		_ = set.multipart.WriteField(key, value)
	case set.isTextPlain():
		set.textPlain = append(set.textPlain, normalizeLineBreaks(key)+"="+normalizeLineBreaks(value))
	case replace:
		set.values.Set(key, value)
	default:
		set.values.Add(key, value)
	}
}

// normalizeLineBreaks turns a lone CR or LF into the CRLF a text/plain body
// separates its entries with, keeping an existing pair as it is
func normalizeLineBreaks(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return strings.ReplaceAll(value, "\n", "\r\n")
}

// encode returns the POST body and the Content-Type that carries it
func (set *formDataSet) encode() (string, string) {
	switch {
	case set.multipart != nil:
		_ = set.multipart.Close()
		return set.buf.String(), set.multipart.FormDataContentType()
	case set.isTextPlain():
		// text/plain writes each entry as name=value followed by CRLF, with
		// no escaping and a CRLF after the last entry
		var sb strings.Builder
		for _, line := range set.textPlain {
			sb.WriteString(line)
			sb.WriteString("\r\n")
		}
		return sb.String(), set.encType
	default:
		return navigation.EncodeFormBodyInCharset(set.values.Encode(), set.charset), set.encType
	}
}

// formControlSelections returns the controls a form submits, in tree order:
// its descendants plus any controls elsewhere in the document linked through
// the form attribute. A control a browser never sends is left out here, so no
// part of a submission can carry it: a disabled control (or one inside a
// disabled fieldset, except in that fieldset's first legend), a control in an
// inert template, a control in a shadow root the form does not own, and a
// submit, button, reset or image control, which is only sent when activated.
func formControlSelections(doc, form *goquery.Selection) []*goquery.Selection {
	var controls []*goquery.Selection
	seen := map[*html.Node]bool{}
	// the checked radios of a group are told apart by tree, form and name: a
	// radio in a template is a group of its own. The last one in tree order wins,
	// disabled or not.
	type radioGroup struct {
		tree *html.Node
		name string
	}
	lastChecked := map[radioGroup]*html.Node{}
	radioKey := func(item *goquery.Selection) (radioGroup, bool) {
		if _, checked := item.Attr("checked"); !checked {
			return radioGroup{}, false
		}
		name, _ := item.Attr("name")
		return radioGroup{tree: treeRoot(item.Nodes[0]), name: name}, name != ""
	}
	add := func(item *goquery.Selection) {
		if len(item.Nodes) == 0 || seen[item.Nodes[0]] || fromNoscriptOfOtherForm(item) {
			return
		}
		if inInertTemplate(item) || isDisabledControl(item) {
			return
		}
		if item.Is("input") {
			switch utils.LowerASCII(item.AttrOr("type", "")) {
			case "submit", "button", "image", "reset":
				return
			case "radio":
				// a group submits one value: the last radio of it the page checks
				if key, ok := radioKey(item); ok && lastChecked[key] != item.Nodes[0] {
					return
				}
			}
		}
		// a shadow root between the control and the form means the form does not
		// own it, whatever the template's inertness
		if crossesShadowRoot(item, form) {
			return
		}
		seen[item.Nodes[0]] = true
		controls = append(controls, item)
	}
	var owned []*goquery.Selection
	doc.Find("input, select, textarea").Each(func(_ int, item *goquery.Selection) {
		if owner := formOwner(doc, item); owner != nil && owner.Nodes[0] == form.Nodes[0] {
			owned = append(owned, item)
			if item.Is("input") && utils.LowerASCII(item.AttrOr("type", "")) == "radio" {
				if key, ok := radioKey(item); ok {
					lastChecked[key] = item.Nodes[0]
				}
			}
		}
	})
	for _, item := range owned {
		add(item)
	}
	return controls
}

// treeRoot returns the nearest template that holds the node, or nil for the
// main document: a template's contents, inert or a declarative shadow root, are
// a tree of their own.
func treeRoot(node *html.Node) *html.Node {
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Type == html.ElementNode && parent.Data == "template" {
			return parent
		}
	}
	return nil
}

// crossesShadowRoot reports whether the control and the form that would own it
// sit in different trees: a form does not own a control of another tree.
func crossesShadowRoot(item, form *goquery.Selection) bool {
	return treeRoot(item.Nodes[0]) != treeRoot(form.Nodes[0])
}

// inInertTemplate reports whether a control sits inside a template that is
// never rendered. A template with shadowrootmode is a declarative shadow root
// attached to its host, so a control inside it is live.
func inInertTemplate(item *goquery.Selection) bool {
	inert := false
	item.ParentsFiltered("template").EachWithBreak(func(_ int, template *goquery.Selection) bool {
		if _, ok := template.Attr("shadowrootmode"); ok {
			return true
		}
		inert = true
		return false
	})
	return inert
}

// statedFormControlValues returns the values a control carries on the page, in
// the order a submission sends them, and whether the page states one at all.
// A control the page leaves empty reports false, so the fill suggestions can
// supply a value for it.
func statedFormControlValues(item *goquery.Selection) ([]string, bool) {
	switch goquery.NodeName(item) {
	case "textarea":
		value := textareaValue(item)
		return []string{value}, value != ""
	case "select":
		values := selectSubmissionValues(item)
		return values, len(values) > 0
	case "input":
		switch utils.LowerASCII(item.AttrOr("type", "")) {
		case "checkbox", "radio":
			// a choice control submits only when it is checked
			if _, checked := item.Attr("checked"); !checked {
				return nil, false
			}
			if value, ok := item.Attr("value"); ok {
				return []string{value}, true
			}
			return []string{utils.ChoiceValue}, true
		}
		if value, ok := item.Attr("value"); ok && value != "" {
			return []string{value}, true
		}
	}
	return nil, false
}

// isUncheckedChoice reports whether a control is a checkbox or radio the page
// leaves unchecked, which a submission never carries.
func isUncheckedChoice(item *goquery.Selection) bool {
	if !item.Is("input") {
		return false
	}
	switch utils.LowerASCII(item.AttrOr("type", "")) {
	case "checkbox", "radio":
		_, checked := item.Attr("checked")
		return !checked
	}
	return false
}

// textareaValue reads a text area's value from its text content, the way a
// browser does: one newline right after the start tag is dropped, and the
// remaining line breaks are submitted as CRLF.
func textareaValue(item *goquery.Selection) string {
	// the parser already drops the newline right after the start tag
	value := item.Text()
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return strings.ReplaceAll(value, "\n", "\r\n")
}

// selectSubmissionValues returns the option values a select submits. A select
// that allows several selections sends every selected option and nothing when
// none is selected, while a single select keeps only the last selected option
// and falls back to its first option when the page marks none.
func selectSubmissionValues(item *goquery.Selection) []string {
	// Template contents are a document fragment of their own, so an option in
	// one is never an option of the select around it: the browser cannot
	// select it, and it must not win the select or the fallback. The check
	// stops at the select, because a template that holds the select too - a
	// declarative shadow root - separates nothing.
	options := item.Find("option").FilterFunction(func(_ int, option *goquery.Selection) bool {
		return option.ParentsFilteredUntil("template", "select").Length() == 0
	})
	if options.Length() == 0 {
		return nil
	}
	_, multiple := item.Attr("multiple")
	size := 0
	if raw, ok := item.Attr("size"); ok {
		if parsed, err := strconv.Atoi(strings.TrimSpace(raw)); err == nil {
			size = parsed
		}
	}
	if multiple {
		// a disabled option is never submitted, even when the page marks it
		// selected
		var selected []string
		options.Each(func(_ int, option *goquery.Selection) {
			if _, ok := option.Attr("selected"); !ok {
				return
			}
			if isDisabledOption(option) {
				return
			}
			selected = append(selected, optionValue(option))
		})
		return selected
	}
	// A single select keeps the last option the page marks selected, disabled
	// or not: a disabled option still carries selectedness, and it wins over
	// the options before it. It then submits nothing, rather than handing the
	// submission to an option the page did not select.
	var winner *goquery.Selection
	options.Each(func(_ int, option *goquery.Selection) {
		if _, ok := option.Attr("selected"); ok {
			winner = option
		}
	})
	if winner != nil {
		if isDisabledOption(winner) {
			return nil
		}
		return []string{optionValue(winner)}
	}
	if size > 1 {
		// a list box the page marks nothing in has nothing selected, and a
		// list box submits only what is selected
		return nil
	}
	// the page marks nothing, so the browser selects the first option it can:
	// the fallback skips the disabled ones instead of taking the first option
	options.EachWithBreak(func(_ int, option *goquery.Selection) bool {
		if isDisabledOption(option) {
			return true
		}
		winner = option
		return false
	})
	if winner == nil {
		return nil
	}
	return []string{optionValue(winner)}
}

// isDisabledOption reports whether an option is disabled, either itself or
// through the optgroup that holds it.
func isDisabledOption(option *goquery.Selection) bool {
	if _, disabled := option.Attr("disabled"); disabled {
		return true
	}
	_, disabled := option.ParentsFiltered("optgroup").Attr("disabled")
	return disabled
}

// optionValue is the value an option submits: its value attribute, or its text
// with the surrounding whitespace removed and inner runs collapsed, as a
// browser reads it.
func optionValue(option *goquery.Selection) string {
	if value, ok := option.Attr("value"); ok {
		return value
	}
	return strings.Join(strings.FieldsFunc(option.Text(), isASCIIWhitespace), " ")
}

// writeFormDataSet writes the entries a browser would submit for the form: the
// controls it sends, in tree order, with the value each one carries on the
// page. A control the page leaves empty takes the value the fill suggestions
// give it, so the crawl still explores a form whose fields are blank.
func writeFormDataSet(ctx context.Context, d decider.Decider, body *formDataSet, doc, form *goquery.Selection) {
	controls := formControlSelections(doc, form)
	fields := make([]interface{}, 0, len(controls))
	for _, control := range controls {
		fields = append(fields, utils.ConvertGoquerySelectionToFormField(control))
	}
	suggestions := utils.FormFillSuggestionsWithDecider(ctx, d, fields)

	for _, control := range controls {
		name, _ := control.Attr("name")
		if name == "" {
			continue
		}
		// a choice control the page leaves unchecked is not part of the data
		// set, and no fill suggestion stands in for it: the submission has to
		// be one the page itself would make
		if isUncheckedChoice(control) {
			continue
		}
		if values, stated := statedFormControlValues(control); stated {
			for _, value := range values {
				body.add(name, value)
			}
			continue
		}
		// a select that states nothing (its selected option is disabled, or a
		// list box or multiple select has nothing selected) is not part of the
		// data set either, so no fill suggestion stands in for it
		if goquery.NodeName(control) == "select" {
			continue
		}
		if value, ok := suggestions.Get(name); ok {
			body.add(name, value)
		}
	}
}

// formOwner resolves the form owner of a control: the form attribute,
// matched by literal id (a CSS selector would misbehave on special
// characters), else the nearest ancestor form. A present form attribute
// reassociates the control: an empty or unmatched value means there is no
// form owner at all, reported as nil.
func formOwner(doc, item *goquery.Selection) *goquery.Selection {
	var form *goquery.Selection
	if fromNoscriptOfOtherForm(item) {
		return nil
	}
	if id, ok := item.Attr("form"); ok {
		if id != "" {
			doc.Find("form").EachWithBreak(func(_ int, f *goquery.Selection) bool {
				if fid, ok := f.Attr("id"); ok && fid == id {
					form = f
					return false
				}
				return true
			})
		}
	} else {
		form = item.Closest("form")
	}
	if form == nil || form.Length() == 0 {
		return nil
	}
	return form
}

// isSubmitButton reports whether a control is a submit button: a button
// whose type is missing or invalid defaults to submit, while button and
// reset never submit
func isSubmitButton(item *goquery.Selection) bool {
	itemType := strings.ToLower(item.AttrOr("type", ""))
	if item.Is("input") {
		return itemType == "submit" || itemType == "image"
	}
	return item.Is("button") && itemType != "button" && itemType != "reset"
}

// isImageInput reports whether a control is an image button, which submits
// click coordinates instead of a name/value pair. A button element with
// type="image" has an invalid type, so it is an ordinary submit button.
func isImageInput(item *goquery.Selection) bool {
	return item.Is("input") && strings.EqualFold(item.AttrOr("type", ""), "image")
}

// isDisabledControl reports whether a control is disabled: it has the disabled
// attribute itself, or sits inside a disabled fieldset, except in that
// fieldset's first legend child
func isDisabledControl(item *goquery.Selection) bool {
	if _, disabled := item.Attr("disabled"); disabled {
		return true
	}
	disabled := false
	item.ParentsFiltered("fieldset").EachWithBreak(func(_ int, fieldset *goquery.Selection) bool {
		if _, ok := fieldset.Attr("disabled"); !ok {
			return true
		}
		if legend := fieldset.ChildrenFiltered("legend").First(); legend.Length() > 0 && legend.HasSelection(item).Length() > 0 {
			return true
		}
		disabled = true
		return false
	})
	return disabled
}

// defaultSubmitter returns the first submit button in tree order whose form
// owner is form, including buttons outside it linked via the form attribute
func defaultSubmitter(doc, form *goquery.Selection) *goquery.Selection {
	var submitter *goquery.Selection
	doc.Find("button, input").EachWithBreak(func(_ int, item *goquery.Selection) bool {
		if !isSubmitButton(item) {
			return true
		}
		if owner := formOwner(doc, item); owner != nil && owner.Nodes[0] == form.Nodes[0] {
			submitter = item
			return false
		}
		return true
	})
	return submitter
}

// bodyButtonFormactionTagParser parses the formaction attribute of submit
// buttons from the response: <button>, <input type="submit"> and
// <input type="image">. The formaction URL is always discovered; the form
// submission itself is only simulated when automatic form filling is enabled,
// asking d about fields the rules cannot fill
func bodyButtonFormactionTagParser(automaticFormFill bool, d decider.Decider, allowDestructive bool) ResponseParserFunc {
	return func(resp *navigation.Response) (navigationRequests []*navigation.Request) {
		resp.Reader.Find(`button[formaction], input[type="submit" i][formaction], input[type="image" i][formaction]`).Each(func(i int, item *goquery.Selection) {
			src, ok := item.Attr("formaction")
			if !ok || src == "" {
				return
			}
			tag := goquery.NodeName(item)
			actionURL := documentURL(src, resp)
			if actionURL == "" {
				return
			}

			// Without automatic form filling the formaction is only discovered
			// as a URL, never submitted. The same applies to buttons that cannot
			// be submitters: a disabled button cannot be activated, and while a
			// missing or invalid type defaults to submit, button and reset never
			// submit.
			buttonType := strings.ToLower(item.AttrOr("type", ""))
			if !automaticFormFill || isDisabledControl(item) || buttonType == "button" || buttonType == "reset" {
				navigationRequests = append(navigationRequests, newDocumentRequest(src, tag, "formaction", resp))
				return
			}

			// a button without a form owner submits nothing, so its formaction
			// is only discovered
			form := formOwner(resp.Reader.Selection, item)
			if form == nil {
				navigationRequests = append(navigationRequests, newDocumentRequest(src, tag, "formaction", resp))
				return
			}

			// formmethod overrides the form's method; an absent formmethod
			// inherits it, an empty or invalid one defaults to GET, and
			// dialog submits nothing
			method, hasFormmethod := item.Attr("formmethod")
			if !hasFormmethod && form != nil && form.Length() > 0 {
				method, _ = form.Attr("method")
			}
			method = strings.ToUpper(method)
			if method == "DIALOG" {
				return
			}
			if method != http.MethodGet && method != http.MethodPost {
				method = http.MethodGet
			}

			// the same refusal as the form parser: a submission to a target the
			// destructive gate refuses is not built. The target is still
			// discovered as a plain GET, the request a crawl without -aff makes,
			// so the gate never finds less than a crawl without it
			if !allowDestructive && destructive.Target(actionURL) {
				navigationRequests = append(navigationRequests, newDocumentRequest(src, tag, "formaction", resp))
				return
			}

			req := &navigation.Request{
				Method:       method,
				URL:          actionURL,
				RootHostname: resp.RootHostname,
				Depth:        resp.Depth,
				Source:       resp.Resp.Request.URL.String(),
				Tag:          tag,
				Attribute:    "formaction",
			}

			// submit the form's fields with the button, like a real submission
			if form != nil && form.Length() > 0 {
				// formenctype overrides the form's enctype for the submission
				encType, ok := item.Attr("formenctype")
				if !ok || encType == "" {
					encType, _ = form.Attr("enctype")
				}
				if encType == "" {
					encType = "application/x-www-form-urlencoded"
				}
				body := newFormDataSet(method, encType)
				body.charset = formSubmissionCharset(form, resp)

				writeFormDataSet(deciderContext(resp), d, body, resp.Reader.Selection, form)
				// the activated submit button contributes its own name/value,
				// appended to the data set without replacing existing fields
				// (an image button submits coordinates instead, which are not simulated)
				if name, ok := item.Attr("name"); ok && name != "" && !isImageInput(item) {
					value, _ := item.Attr("value")
					body.add(name, value)
				}

				switch method {
				case http.MethodGet:
					parsed, err := urlutil.Parse(actionURL)
					if err == nil {
						// a GET submission replaces the action URL's query with
						// the form data set instead of merging them
						parsed.Params = body.values
						// the form's fields are part of what is submitted, and a
						// hidden field can carry the action the formaction does
						// not name: the gate reads the URL that goes out
						submitted := parsed.String()
						if !allowDestructive && destructive.Target(submitted) {
							navigationRequests = append(navigationRequests, newDocumentRequest(src, tag, "formaction", resp))
							return
						}
						req.URL = navigation.EncodeFormURLInCharset(submitted, body.charset)
					}
				case http.MethodPost:
					bodyString, contentType := body.encode()
					req.Body = bodyString
					req.Headers = map[string]string{"Content-Type": contentType}
				}
			}
			navigationRequests = append(navigationRequests, req)
		})
		return
	}
}

// formSubmissionCharset returns the charset a form is submitted in: the first
// charset its accept-charset attribute names that this build knows, and the
// charset of the page when it names none.
//
// The data set is written in that charset, while the action reference is
// resolved in the charset of the page, which is why the two are separate.
func formSubmissionCharset(form *goquery.Selection, resp *navigation.Response) string {
	if form != nil {
		if accept, ok := form.Attr("accept-charset"); ok {
			for _, label := range strings.Fields(accept) {
				if name, known := navigation.KnownCharset(label); known {
					return name
				}
			}
		}
	}
	return resp.Charset
}

// bodyHtmlManifestTagParser parses body manifest tag from response
func bodyHtmlManifestTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("html[manifest]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("manifest")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "html", "manifest", resp))
		}
	})
	return
}

// bodyHtmlDoctypeTagParser parses body doctype tag from response
func bodyHtmlDoctypeTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	if len(resp.Reader.Nodes) < 1 || resp.Reader.Nodes[0].FirstChild == nil {
		return
	}
	docTypeNode := resp.Reader.Nodes[0].FirstChild
	if docTypeNode.Type != html.DoctypeNode {
		return
	}
	if len(docTypeNode.Attr) == 0 || strings.ToLower(docTypeNode.Attr[0].Key) != "system" {
		return
	}
	navigationRequests = append(navigationRequests, newDocumentRequest(docTypeNode.Attr[0].Val, "html", "doctype", resp))
	return
}

// bodyFormTagParser parses forms from response, asking d about fields the rules cannot fill
func bodyFormTagParser(d decider.Decider, allowDestructive bool) ResponseParserFunc {
	return func(resp *navigation.Response) []*navigation.Request {
		return parseForms(deciderContext(resp), resp, d, allowDestructive)
	}
}

// deciderContext is the crawl context carried by the response request.
// Standard and hybrid attach it so cancelling the crawl stops a decision.
func deciderContext(resp *navigation.Response) context.Context {
	if resp != nil && resp.Resp != nil && resp.Resp.Request != nil {
		if ctx := resp.Resp.Request.Context(); ctx != nil {
			return ctx
		}
	}
	return context.Background()
}

func parseForms(ctx context.Context, resp *navigation.Response, d decider.Decider, allowDestructive bool) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("form").Each(func(i int, item *goquery.Selection) {
		href, _ := item.Attr("action")
		encType, ok := item.Attr("enctype")
		if !ok || encType == "" {
			encType = "application/x-www-form-urlencoded"
		}

		method, _ := item.Attr("method")
		if method == "" {
			method = "GET"
		}

		// the default submitter makes a plain submission of the form. A
		// formaction on it is submitted by the formaction parser, so this
		// request stays the form's own and carries no submitter entry;
		// without one, its formmethod and formenctype override the form's
		submitter := defaultSubmitter(resp.Reader.Selection, item)
		if submitter != nil {
			if isDisabledControl(submitter) {
				submitter = nil
			}
		}
		submitterEntry := submitter != nil && !isImageInput(submitter)
		if submitter != nil && submitter.AttrOr("formaction", "") != "" {
			submitterEntry = false
		} else if submitter != nil {
			if formmethod, ok := submitter.Attr("formmethod"); ok {
				method = formmethod
			}
			if formenctype := submitter.AttrOr("formenctype", ""); formenctype != "" {
				encType = formenctype
			}
		}

		method = strings.ToUpper(method)
		// dialog forms close the dialog without submitting; any invalid
		// method defaults to GET
		if method == "DIALOG" {
			return
		}
		if method != http.MethodGet && method != http.MethodPost {
			method = http.MethodGet
		}

		var actionURL string
		if strings.TrimSpace(href) == "" {
			// A missing or empty action submits to the document URL, not the <base href>.
			requestURL := *resp.Resp.Request.URL
			requestURL.Fragment = ""
			actionURL = requestURL.String()
		} else {
			actionURL = documentURL(href, resp)
		}
		if actionURL == "" {
			return
		}
		// submitting a form changes state, so a target the destructive gate
		// refuses is not submitted here either: the headless engine already
		// refuses to fill and submit that form, and every engine parses its
		// forms through this function
		if !allowDestructive {
			// a GET submission replaces the action's query with the form's
			// fields, so the action's own query is not what is requested and
			// says nothing about the submission; a POST keeps it
			gate := actionURL
			if method == http.MethodGet {
				if u, err := url.Parse(actionURL); err == nil {
					u.RawQuery = ""
					gate = u.String()
				}
			}
			if destructive.Target(gate) {
				return
			}
		}

		parsed, err := urlutil.Parse(actionURL)
		if err != nil {
			gologger.Warning().Msgf("bodyFormTagParser :failed to parse url %v got %v", actionURL, err)
			return
		}

		body := newFormDataSet(method, encType)
		// the data set is written in the charset of the form, which its
		// accept-charset can override; the action reference is resolved in the
		// charset of the page, which is why the two are separate
		body.charset = formSubmissionCharset(item, resp)
		// the data set is what the page itself carries, in tree order, with a
		// fill suggestion only where the page leaves a control empty
		writeFormDataSet(ctx, d, body, resp.Reader.Selection, item)
		// a plain form submission is made by its default submitter, which
		// contributes its own name/value when it can be activated
		if submitterEntry {
			if name, ok := submitter.Attr("name"); ok && name != "" {
				value, _ := submitter.Attr("value")
				body.add(name, value)
			}
		}

		req := &navigation.Request{
			Method:       method,
			URL:          actionURL,
			Depth:        resp.Depth,
			RootHostname: resp.RootHostname,
			Tag:          "form",
			Attribute:    "action",
			Source:       resp.Resp.Request.URL.String(),
		}
		switch method {
		case "GET":
			// a GET submission replaces the action URL's query with
			// the form data set instead of merging them
			parsed.Params = body.values
			// the action can be carried by a field rather than by the action
			// attribute, and a GET submission puts it in the query, so the URL
			// that is submitted is the one the gate has to read. It is read
			// before the charset conversion: the detector reads UTF-8, and a
			// legacy-charset page would hand it bytes it cannot decode.
			submitted := parsed.String()
			if !allowDestructive && destructive.Target(submitted) {
				return
			}
			req.URL = navigation.EncodeFormURLInCharset(submitted, body.charset)
		case "POST":
			bodyString, contentType := body.encode()
			req.Body = bodyString
			req.Headers = map[string]string{"Content-Type": contentType}
		}
		navigationRequests = append(navigationRequests, req)
	})
	return
}

// bodyMetaContentTagParser parses meta content tag from response
func bodyMetaContentTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("meta").Each(func(i int, item *goquery.Selection) {
		header, ok := item.Attr("content")
		if !ok {
			return
		}
		// a refresh target is a URL of any shape, "0; url=/next" included,
		// which the endpoint regex does not match without a file extension
		equiv, _ := item.Attr("http-equiv")
		equiv = strings.TrimSpace(equiv)
		if strings.EqualFold(equiv, "refresh") {
			if target := utils.ParseRefreshTag(header); target != "" {
				navigationRequests = append(navigationRequests, newDocumentRequest(target, "meta", "refresh", resp))
				return
			}
		}
		// browsers ignore report-uri in a meta policy, but the server-side
		// endpoint it names is real
		reported := map[string]bool{}
		if strings.EqualFold(equiv, "content-security-policy") || strings.EqualFold(equiv, "content-security-policy-report-only") {
			for _, target := range utils.ParseCSPReportURIs(header) {
				reported[target] = true
				navigationRequests = append(navigationRequests, newDocumentRequest(target, "meta", strings.ToLower(equiv), resp))
			}
		}
		extracted := utils.ExtractRelativeEndpoints(header)
		for _, item := range extracted {
			// a report target is already queued above, with its own attribute
			if reported[item] {
				continue
			}
			navigationRequests = append(navigationRequests, newDocumentRequest(item, "meta", "refresh", resp))
		}
	})
	return
}

func bodyHtmxAttrParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	// exclude hx-delete
	resp.Reader.Find("[hx-get],[hx-post],[hx-put],[hx-patch]").Each(func(i int, item *goquery.Selection) {
		add := func(method, url, attribute string) {
			navigationRequests = append(navigationRequests, &navigation.Request{
				Method:       method,
				URL:          url,
				Attribute:    attribute,
				RootHostname: resp.RootHostname,
				Depth:        resp.Depth,
				Source:       resp.Resp.Request.URL.String(),
				Tag:          "htmx",
			})
		}

		if hxGet, ok := item.Attr("hx-get"); ok && hxGet != "" {
			add(http.MethodGet, documentURL(hxGet, resp), "hx-get")
		}
		if hxPost, ok := item.Attr(("hx-post")); ok && hxPost != "" {
			add(http.MethodPost, documentURL(hxPost, resp), "hx-post")
		}
		if hxPut, ok := item.Attr(("hx-put")); ok && hxPut != "" {
			add(http.MethodPut, documentURL(hxPut, resp), "hx-put")
		}
		if hxPatch, ok := item.Attr(("hx-patch")); ok && hxPatch != "" {
			add(http.MethodPatch, documentURL(hxPatch, resp), "hx-patch")
		}
	})
	return
}

// -------------------------------------------------------------------------
// Begin JS Regex based parsers
// -------------------------------------------------------------------------

// scriptContentRegexParser parses script content endpoints from response
func scriptContentRegexParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("script").Each(func(i int, item *goquery.Selection) {
		text := item.Text()
		if text == "" {
			return
		}

		endpoints := utils.ExtractRelativeEndpoints(text)
		for _, item := range endpoints {
			navigationRequests = append(navigationRequests, newScriptRequest(item, "script", "text", resp))
		}
	})
	return
}

// scriptJSFileRegexParser parses relative endpoints from js file pages
func scriptJSFileRegexParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	// Only process javascript file based on path or content type
	// CSS, JS are supported for relative endpoint extraction.
	path := strings.ToLower(resp.Resp.Request.URL.Path)
	contentType := resp.Resp.Header.Get("Content-Type")
	if !stringsutil.HasSuffixAny(path, ".js", ".css") && !isJavaScriptContentType(contentType) {
		return
	}

	// its paths are relative to /_next/, not to the manifest; see nextBuildManifestParser
	if utils.IsNextBuildManifest(resp.Resp.Request.URL.Path) {
		return
	}

	endpointsItems := utils.ExtractRelativeEndpoints(withoutViteDeps(resp))
	for _, item := range endpointsItems {
		navigationRequests = append(navigationRequests, navigation.NewScriptNavigationRequestURL(item, resp.Resp.Request.URL.String(), "js", "regex", resp))
	}
	return
}

// nextBuildManifestParser queues the page routes and chunk files a Next.js
// _buildManifest.js lists. Chunks of pages no link points to are only named
// here, and their paths resolve against /_next/, not the manifest URL.
func nextBuildManifestParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	if resp.Resp == nil || resp.Resp.Request == nil {
		return
	}
	manifestURL := resp.Resp.Request.URL
	if !utils.IsNextBuildManifest(manifestURL.Path) {
		return
	}
	// the manifest path includes the asset prefix; routes use the basePath,
	// which differs from it for a relative assetPrefix
	manifestPrefix := manifestURL.Path[:strings.Index(manifestURL.Path, "/_next/static/")]
	root := manifestURL.Scheme + "://" + manifestURL.Host
	assetRoot := root + manifestPrefix
	routeRoot := root + utils.NextBuildManifestRouteBasePath(resp.Body, manifestPrefix)
	source := manifestURL.String()
	routes, rewrites, assets := utils.ParseNextBuildManifest(resp.Body)
	// a manifest on another host, such as an assetPrefix CDN, does not tell
	// which origin serves the pages, so only its chunks are queued; the www
	// host a seed redirects to is the same app
	appHost := func(host string) string { return strings.TrimPrefix(strings.ToLower(host), "www.") }
	if resp.RootHostname == "" || appHost(manifestURL.Hostname()) == appHost(resp.RootHostname) {
		queue := func(base string, paths []string) {
			for _, path := range paths {
				target := base + path
				if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
					target = path
				}
				navigationRequests = append(navigationRequests, navigation.NewScriptNavigationRequestURL(target, source, "js", "next-build-manifest", resp))
			}
		}
		queue(routeRoot, routes)
		queue(root, rewrites)
	}
	for _, asset := range assets {
		navigationRequests = append(navigationRequests, navigation.NewScriptNavigationRequestURL(assetRoot+"/_next/"+asset, source, "js", "next-build-manifest", resp))
	}
	return
}

// webpackChunkParser queues the lazy chunks a webpack 5 runtime can load.
// Their names are built at run time from id maps, so no string in the
// bundle holds a whole chunk path.
func webpackChunkParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	if resp.Resp == nil || resp.Resp.Request == nil {
		return
	}
	path := strings.ToLower(resp.Resp.Request.URL.Path)
	if strings.HasSuffix(path, ".css") || (!strings.HasSuffix(path, ".js") && !isJavaScriptContentType(resp.Resp.Header.Get("Content-Type"))) {
		return
	}
	files, publicPath, literal := utils.WebpackChunks(resp.Body)
	source := resp.Resp.Request.URL.String()
	for _, file := range files {
		if target := webpackChunkURL(resp.Resp.Request.URL, resp.RootHostname, file, publicPath, literal); target != "" {
			navigationRequests = append(navigationRequests, navigation.NewScriptNavigationRequestURL(target, source, "js", "webpack-chunk", resp))
		}
	}
	return
}

// webpackChunkURL places a chunk file, trusting in order: an absolute
// publicPath; a root-relative publicPath on the crawled host; the runtime
// sitting in the chunk's own folder, as on an asset CDN, with a relative
// literal publicPath applied under it. Anything else, such as a publicPath set
// from a global at run time, cannot be placed.
func webpackChunkURL(script *url.URL, rootHostname, file, publicPath string, literal bool) string {
	origin := script.Scheme + "://" + script.Host
	if literal && (strings.HasPrefix(publicPath, "https://") || strings.HasPrefix(publicPath, "http://")) {
		return publicPath + file
	}
	if literal && strings.HasPrefix(publicPath, "//") {
		return script.Scheme + ":" + publicPath + file
	}
	if literal && strings.HasPrefix(publicPath, "/") && (rootHostname == "" || strings.EqualFold(script.Hostname(), rootHostname)) {
		return origin + publicPath + file
	}
	if i := strings.LastIndex(file, "/"); i >= 0 {
		fileDir := file[:i+1]
		scriptDir := script.Path[:strings.LastIndex(script.Path, "/")+1]
		if strings.HasSuffix(scriptDir, "/"+fileDir) {
			base := strings.TrimSuffix(scriptDir, fileDir)
			if literal && publicPath != "" && !strings.HasPrefix(publicPath, "/") {
				base += publicPath
			}
			return origin + base + file
		}
	} else {
		scriptDir := script.Path[:strings.LastIndex(script.Path, "/")+1]
		if literal && publicPath != "" && !strings.HasPrefix(publicPath, "/") {
			scriptDir += publicPath
		}
		return origin + scriptDir + file
	}
	return ""
}

// viteDeps reads the __vite__mapDeps lists of a JavaScript response and the
// app base they resolve against. ok is false when the base cannot be told
// from the bundle path; the lists are then left to the ordinary parsers.
func viteDeps(resp *navigation.Response) (base string, deps []string, spans [][2]int, ok bool) {
	if resp.Resp == nil || resp.Resp.Request == nil {
		return "", nil, nil, false
	}
	path := strings.ToLower(resp.Resp.Request.URL.Path)
	if strings.HasSuffix(path, ".css") || (!strings.HasSuffix(path, ".js") && !isJavaScriptContentType(resp.Resp.Header.Get("Content-Type"))) {
		return "", nil, nil, false
	}
	deps, spans = utils.ViteMapDeps(resp.Body)
	// the escaped path, so a %23 in a folder name stays a path character
	base, ok = viteBase(resp.Resp.Request.URL.EscapedPath(), deps)
	return base, deps, spans, ok
}

// withoutViteDeps blanks the __vite__mapDeps lists viteMapDepsParser places,
// as their base-relative entries read against the bundle's folder are wrong.
// Equal strings elsewhere in the body are kept.
func withoutViteDeps(resp *navigation.Response) string {
	_, _, spans, ok := viteDeps(resp)
	if !ok {
		return resp.Body
	}
	body := []byte(resp.Body)
	for _, span := range spans {
		for i := span[0]; i < span[1]; i++ {
			body[i] = ' '
		}
	}
	return string(body)
}

// viteMapDepsParser queues the files a Vite bundle lists in __vite__mapDeps.
func viteMapDepsParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	base, deps, _, ok := viteDeps(resp)
	if !ok {
		return
	}
	source := resp.Resp.Request.URL.String()
	seen := make(map[string]struct{}, len(deps))
	for _, dep := range deps {
		target := dep
		if utils.IsBaseRelativeViteDep(dep) {
			target = base + dep
		}
		if _, ok := seen[target]; ok {
			continue
		}
		seen[target] = struct{}{}
		navigationRequests = append(navigationRequests, navigation.NewScriptNavigationRequestURL(target, source, "js", "vite-mapdeps", resp))
	}
	return
}

// viteBase finds the app base from the bundle's own path: a bundle in
// /docs/assets/chunks/ listing assets/chunks/x.js means a base of /docs/.
// Entries that point to different bases leave it unknown.
func viteBase(scriptPath string, deps []string) (string, bool) {
	scriptDir := scriptPath[:strings.LastIndex(scriptPath, "/")+1]
	base := ""
	for _, dep := range deps {
		i := strings.LastIndex(dep, "/")
		if i < 0 || !utils.IsBaseRelativeViteDep(dep) {
			continue
		}
		depDir := dep[:i+1]
		if !strings.HasSuffix(scriptDir, "/"+depDir) {
			// A bundle can sit outside the chunk folder it lists, for example
			// assets/index.js listing assets/chunks/a.js. Match the leading
			// folder both paths share under the app base.
			matched := ""
			for end := 0; end < len(depDir); {
				slash := strings.IndexByte(depDir[end:], '/')
				if slash < 0 {
					break
				}
				end += slash + 1
				if strings.HasSuffix(scriptDir, "/"+depDir[:end]) {
					matched = depDir[:end]
				}
			}
			if matched == "" {
				continue
			}
			depDir = matched
		}
		candidate := strings.TrimSuffix(scriptDir, depDir)
		if base != "" && base != candidate {
			return "", false
		}
		base = candidate
	}
	return base, base != ""
}

// scriptJSFileSourceMapParser queues the source map a script names in its
// SourceMap header or sourceMappingURL comment. A data: map is read in place.
func scriptJSFileSourceMapParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	if resp.Resp == nil {
		return
	}
	path := strings.ToLower(resp.Resp.Request.URL.Path)
	if strings.HasSuffix(path, ".css") || (!strings.HasSuffix(path, ".js") && !isJavaScriptContentType(resp.Resp.Header.Get("Content-Type"))) {
		return
	}
	mapURL := utils.SourceMapURL(resp.Resp.Header, resp.Body)
	if mapURL == "" {
		return
	}
	if data, ok := utils.DecodeSourceMapDataURI(mapURL); ok {
		return sourceMapEndpoints(data, resp)
	}
	return []*navigation.Request{
		navigation.NewScriptNavigationRequestURL(mapURL, resp.Resp.Request.URL.String(), "js", utils.SourceMapAttribute, resp),
	}
}

// sourceMapParser parses endpoints from the original sources a source map
// embeds, which minified scripts no longer show.
func sourceMapParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	if resp.Resp == nil {
		return
	}
	body := strings.TrimSpace(resp.Body)
	// A map named by a SourceMap header may be served without a .map path.
	looksLikeMap := strings.HasPrefix(body, "{") && strings.Contains(body, `"sourcesContent"`)
	if !looksLikeMap && !strings.HasSuffix(strings.ToLower(resp.Resp.Request.URL.Path), ".map") {
		return
	}
	return sourceMapEndpoints([]byte(body), resp)
}

// sourceMapEndpoints tags the endpoints "sourcemap" with a "regex" attribute,
// so that unlike the map request itself they keep the default extension filter.
func sourceMapEndpoints(data []byte, resp *navigation.Response) (navigationRequests []*navigation.Request) {
	contents, err := utils.SourceMapContents(data)
	if err != nil {
		gologger.Debug().Msgf("could not parse source map from %s: %v", resp.Resp.Request.URL, err)
		return
	}
	source := resp.Resp.Request.URL.String()
	for _, content := range contents {
		for _, item := range utils.ExtractRelativeEndpoints(content) {
			navigationRequests = append(navigationRequests, navigation.NewScriptNavigationRequestURL(item, source, "sourcemap", "regex", resp))
		}
	}
	return
}

// openAPISpecParser queues the GET endpoints of a Swagger or OpenAPI document.
// An OpenAPI document is a document, not a script: the URLs it lists are
// written in the document, so they keep the document rule and the charset of
// the page that served them, even though they look like the script-derived
// endpoints the parsers above mine.
func openAPISpecParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	if resp.Resp == nil {
		return
	}
	body := strings.TrimSpace(resp.Body)
	path := strings.ToLower(resp.Resp.Request.URL.Path)
	// cheap checks first, so ordinary pages are never YAML-decoded
	isYAMLFile := strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml")
	if !strings.HasPrefix(body, "{") && !isYAMLFile {
		return
	}
	if !strings.Contains(body, "paths") || (!strings.Contains(body, "openapi") && !strings.Contains(body, "swagger")) {
		return
	}
	endpoints, ok := utils.OpenAPIEndpoints([]byte(body))
	if !ok {
		return
	}
	source := resp.Resp.Request.URL.String()
	for _, endpoint := range endpoints {
		navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(endpoint, source, "openapi", "path", resp))
	}
	return
}

// wsdlParser queues the service addresses, imported documents and HTTP binding
// operations a WSDL document names.
func wsdlParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	if resp.Resp == nil || (!strings.Contains(resp.Body, "wsdl") && !strings.Contains(resp.Body, "XMLSchema")) {
		return
	}
	locations, ok := utils.WSDLLocations(resp.Body)
	if !ok {
		return
	}
	source := resp.Resp.Request.URL.String()
	for _, location := range locations {
		navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(location, source, "wsdl", "location", resp))
	}
	return
}

// soapServiceParser asks an ASP.NET (.asmx) or WCF (.svc) service for its
// WSDL. A service can turn off the help page that points to its WSDL and
// still serve ?wsdl.
func soapServiceParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	if resp.Resp == nil || resp.StatusCode == http.StatusNotFound || resp.IsRedirect() {
		return
	}
	serviceURL := resp.Resp.Request.URL
	if serviceURL.RawQuery != "" {
		return
	}
	if !utils.IsSOAPServicePath(serviceURL.Path) {
		return
	}
	wsdlURL := *serviceURL
	wsdlURL.RawQuery = "wsdl"
	wsdlURL.Fragment = ""
	return []*navigation.Request{navigation.NewNavigationRequestURLFromResponse(wsdlURL.String(), serviceURL.String(), "wsdl", "service", resp)}
}

// A WebSocket URL is a URL a script builds, and the URL standard writes the
// query of one as UTF-8 whatever charset the page that carried the script was
// served in, so it takes the script path and not the document one.
func webSocketURLParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	if resp.Resp == nil {
		return
	}
	source := resp.Resp.Request.URL.String()
	for _, endpoint := range utils.ExtractWebSocketURLs(resp.Body) {
		navigationRequests = append(navigationRequests, navigation.NewScriptNavigationRequestURL(endpoint, source, "websocket", "url", resp))
	}
	return
}

// isJavaScriptContentType reports whether a Content-Type header identifies JavaScript.
func isJavaScriptContentType(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.TrimSpace(strings.Split(contentType, ";")[0])
	}
	mediaType = strings.ToLower(mediaType)
	switch mediaType {
	case "application/javascript", "text/javascript",
		"application/x-javascript", "text/x-javascript",
		"application/ecmascript", "text/ecmascript":
		return true
	}
	// old types with a version, such as text/javascript1.5
	return stringsutil.HasPrefixAny(mediaType, "text/javascript1", "application/javascript1")
}

// isTextualResponse reports whether resp's body should be regex-scraped for
// endpoints. The media type decides it, and a response that declares no usable
// type is sniffed from its bytes; utils.IsTextualBody owns both readings.
func isTextualResponse(resp *navigation.Response) bool {
	if resp == nil || resp.Resp == nil {
		return false
	}
	return utils.IsTextualBody(resp.Body, resp.Resp.Header.Get("Content-Type"))
}

// bodyScrapeEndpointsParser parses scraped URLs from HTML body
func bodyScrapeEndpointsParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	// Only scrape TEXTUAL bodies. pageBodyRegex matches `./x` and `../x`,
	// which occur by chance in binary data: a 260KB PNG yields "./6" from its
	// pixel bytes, that resolves against the image's own URL, and the crawler
	// then requests a sibling path the site never served.
	//
	// The extension denylist cannot catch this. It rejects the ".png" the
	// noise came FROM, while the mined string is extensionless and passes --
	// so scraping a binary body launders denied-extension content into
	// allowed-extension requests.
	//
	// A response with no declared type is sniffed, not skipped -- see
	// isTextualResponse.
	if !isTextualResponse(resp) {
		return
	}
	// its paths are relative to /_next/, not to the manifest; see nextBuildManifestParser
	if utils.IsNextBuildManifest(resp.Resp.Request.URL.Path) {
		return
	}

	endpoints := utils.ExtractBodyEndpoints(withoutViteDeps(resp))
	for _, item := range endpoints {
		navigationRequests = append(navigationRequests, navigation.NewScriptNavigationRequestURL(item, resp.Resp.Request.URL.String(), "html", "regex", resp))
	}
	return
}

// customFieldRegexParser parses custom regex from HTML body and header
func customFieldRegexParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	var customField = make(map[string][]string)
	for _, v := range output.CustomFieldsSnapshot() {
		results := []string{}
		for _, re := range v.CompileRegex {
			matches := [][]string{}

			// read body
			if v.Part == output.Body.ToString() || v.Part == output.Response.ToString() {
				matches = re.FindAllStringSubmatch(string(resp.Body), -1)
			}

			// read header
			if v.Part == output.Header.ToString() || v.Part == output.Response.ToString() {
				for key, v := range resp.Resp.Header {
					header := key + ": " + strings.Join(v, "\n")
					headerMatches := re.FindAllStringSubmatch(header, -1)
					matches = append(matches, headerMatches...)
				}
			}

			for _, match := range matches {
				if v.Group < 0 || len(match) < (v.Group+1) {
					continue
				}
				matchString := match[v.Group]
				results = append(results, matchString)
			}
		}
		if len(results) > 0 {
			customField[v.GetName()] = results
		}
	}
	if len(customField) != 0 {
		navigationRequests = append(navigationRequests, &navigation.Request{
			Method:       "GET",
			URL:          resp.Resp.Request.URL.String(),
			Depth:        resp.Depth,
			CustomFields: customField,
		})
	}
	return
}
