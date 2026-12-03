package parser

import (
	"context"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/decider"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/utils"
	stringsutil "github.com/projectdiscovery/utils/strings"
	urlutil "github.com/projectdiscovery/utils/url"
	"golang.org/x/net/html"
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

		// Body based parsers
		{bodyParser, bodyATagParser},
		{bodyParser, bodyLinkHrefTagParser},
		{bodyParser, bodyBackgroundTagParser},
		{bodyParser, bodyAudioTagParser},
		{bodyParser, bodyAppletTagParser},
		{bodyParser, bodyImgTagParser},
		{bodyParser, bodyObjectTagParser},
		{bodyParser, bodySvgTagParser},
		{bodyParser, bodyTableTagParser},
		{bodyParser, bodyVideoTagParser},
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

		// custom field regex parser
		{bodyParser, customFieldRegexParser},
	}
}

// parseResponse runs the response parsers on the navigation response
func (p *Parser) ParseResponse(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	for _, parser := range *p {
		switch {
		case parser.parserType == headerParser && resp.Resp != nil:
			navigationRequests = appendFiltered(navigationRequests, parser.parserFunc(resp))
		case parser.parserType == bodyParser && resp.Reader != nil:
			navigationRequests = appendFiltered(navigationRequests, parser.parserFunc(resp))
		case parser.parserType == contentParser && len(resp.Body) > 0:
			navigationRequests = appendFiltered(navigationRequests, parser.parserFunc(resp))
		}
	}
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
	header := resp.Resp.Header.Get("Link")
	if header == "" {
		return
	}
	values := utils.ParseLinkTag(header)
	for _, value := range values {
		navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(value, resp.Resp.Request.URL.String(), "header", "link", resp))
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

// -------------------------------------------------------------------------
// Begin Body based parsers
// -------------------------------------------------------------------------

// bodyATagParser parses A tag from response
func bodyATagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("a").Each(func(i int, item *goquery.Selection) {
		href, ok := item.Attr("href")
		if ok && href != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(href, resp.Resp.Request.URL.String(), "a", "href", resp))
		}
		ping, ok := item.Attr("ping")
		if ok && ping != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(ping, resp.Resp.Request.URL.String(), "a", "ping", resp))
		}
	})
	return
}

// bodyLinkHrefTagParser parses link tag from response
func bodyLinkHrefTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("link[href]").Each(func(i int, item *goquery.Selection) {
		href, ok := item.Attr("href")
		if ok && href != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(href, resp.Resp.Request.URL.String(), "link", "href", resp))
		}
	})
	return
}

// bodyEmbedTagParser parses Embed tag from response
func bodyEmbedTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("embed[src]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "embed", "src", resp))
		}
	})
	return
}

// bodyFrameTagParser parses frame tag from response
func bodyFrameTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("frame[src]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "frame", "src", resp))
		}
	})
	return
}

// bodyIframeTagParser parses iframe tag from response
func bodyIframeTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("iframe").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "iframe", "src", resp))
		}
		srcDoc, ok := item.Attr("srcdoc")
		if ok && srcDoc != "" {
			endpoints := utils.ExtractRelativeEndpoints(srcDoc)
			for _, item := range endpoints {
				navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(item, resp.Resp.Request.URL.String(), "iframe", "srcdoc", resp))
			}
		}
	})
	return
}

// bodyInputSrcTagParser parses input image src tag from response
func bodyInputSrcTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("input[type='image' i]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "input-image", "src", resp))
		}
	})
	return
}

// bodyIsindexActionTagParser parses isindex action tag from response
func bodyIsindexActionTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("isindex[action]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("action")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "isindex", "action", resp))
		}
	})
	return
}

// bodyScriptSrcTagParser parses script src tag from response
func bodyScriptSrcTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("script[src]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "script", "src", resp))
		}
	})
	return
}

// bodyBackgroundTagParser parses body background tag from response
func bodyBackgroundTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("body[background]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("background")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "body", "background", resp))
		}
	})
	return
}

// bodyAudioTagParser parses body audio tag from response
func bodyAudioTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("audio").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("src")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "audio", "src", resp))
		}
		item.Find("source").Each(func(i int, s *goquery.Selection) {
			src, ok := s.Attr("src")
			if ok && src != "" {
				navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "audio", "source", resp))
			}
			srcSet, ok := s.Attr("srcset")
			if ok && srcSet != "" {
				for _, value := range utils.ParseSRCSetTag(srcSet) {
					navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(value, resp.Resp.Request.URL.String(), "audio", "sourcesrcset", resp))
				}
			}
		})
	})
	return
}

// bodyAppletTagParser parses body applet tag from response
func bodyAppletTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("applet").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("archive")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "applet", "archive", resp))
		}
		srcCodebase, ok := item.Attr("codebase")
		if ok && srcCodebase != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(srcCodebase, resp.Resp.Request.URL.String(), "applet", "codebase", resp))
		}
	})
	return
}

// bodyImgTagParser parses Img tag from response
func bodyImgTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("img").Each(func(i int, item *goquery.Selection) {
		srcDynsrc, ok := item.Attr("dynsrc")
		if ok && srcDynsrc != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(srcDynsrc, resp.Resp.Request.URL.String(), "img", "dynsrc", resp))
		}
		srcLongdesc, ok := item.Attr("longdesc")
		if ok && srcLongdesc != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(srcLongdesc, resp.Resp.Request.URL.String(), "img", "longdesc", resp))
		}
		srcLowsrc, ok := item.Attr("lowsrc")
		if ok && srcLowsrc != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(srcLowsrc, resp.Resp.Request.URL.String(), "img", "lowsrc", resp))
		}
		src, ok := item.Attr("src")
		// TODO: Add data:uri/data:image parsing
		if ok && src != "" && src != "#" && !strings.HasPrefix(src, "data:") {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "img", "src", resp))
		}
		srcSet, ok := item.Attr("srcset")
		if ok && srcSet != "" {
			for _, value := range utils.ParseSRCSetTag(srcSet) {
				navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(value, resp.Resp.Request.URL.String(), "img", "srcset", resp))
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
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(srcData, resp.Resp.Request.URL.String(), "src", "data", resp))
		}
		srcCodebase, ok := item.Attr("codebase")
		if ok && srcCodebase != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(srcCodebase, resp.Resp.Request.URL.String(), "src", "codebase", resp))
		}
		item.Find("param").Each(func(i int, s *goquery.Selection) {
			srcValue, ok := s.Attr("value")
			if ok && srcValue != "" {
				navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(srcValue, resp.Resp.Request.URL.String(), "src", "value", resp))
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
				navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(hrefData, resp.Resp.Request.URL.String(), "svg", "image-href", resp))
			}
		})
		item.Find("script").Each(func(i int, s *goquery.Selection) {
			hrefData, ok := s.Attr("href")
			if ok && hrefData != "" {
				navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(hrefData, resp.Resp.Request.URL.String(), "svg", "script-href", resp))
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
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(srcData, resp.Resp.Request.URL.String(), "table", "background", resp))
		}
		item.Find("td").Each(func(i int, s *goquery.Selection) {
			srcValue, ok := s.Attr("background")
			if ok && srcValue != "" {
				navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(srcValue, resp.Resp.Request.URL.String(), "table", "td-background", resp))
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
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "video", "src", resp))
		}
		srcData, ok := item.Attr("poster")
		if ok && srcData != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(srcData, resp.Resp.Request.URL.String(), "video", "poster", resp))
		}
		item.Find("track").Each(func(i int, s *goquery.Selection) {
			srcValue, ok := s.Attr("src")
			if ok && srcValue != "" {
				navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(srcValue, resp.Resp.Request.URL.String(), "video", "track-src", resp))
			}
		})
	})
	return
}

// bodyBlockquoteCiteTagParser parses blockquote cite tags from the response
func bodyBlockquoteCiteTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("blockquote[cite]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("cite")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "blockquote", "cite", resp))
		}
	})
	return
}

// bodyMapAreaTagParser parses map area href and ping attributes from response
func bodyMapAreaTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("area").Each(func(i int, item *goquery.Selection) {
		href, ok := item.Attr("href")
		if ok && href != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(href, resp.Resp.Request.URL.String(), "area", "href", resp))
		}
		ping, ok := item.Attr("ping")
		if ok && ping != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(ping, resp.Resp.Request.URL.String(), "area", "ping", resp))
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
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "import", "implementation", resp))
		}
	})
	return
}

// collectFormControls returns the form field suggestions for the controls
// associated with a form: its descendants plus any controls elsewhere in the
// document linked via the form attribute
func collectFormControls(doc, form *goquery.Selection) []interface{} {
	formFields := []interface{}{}
	seen := map[*html.Node]bool{}
	add := func(item *goquery.Selection) {
		if len(item.Nodes) == 0 || seen[item.Nodes[0]] {
			return
		}
		// submit/button/image/reset controls are only successful when
		// activated, so they never join the data set here
		if item.Is("input") {
			switch strings.ToLower(item.AttrOr("type", "")) {
			case "submit", "button", "image", "reset":
				return
			}
		}
		seen[item.Nodes[0]] = true
		formFields = append(formFields, utils.ConvertGoquerySelectionToFormField(item))
	}
	form.Find("input, select, textarea").Each(func(index int, item *goquery.Selection) {
		add(item)
	})
	if id, ok := form.Attr("id"); ok && id != "" {
		doc.Find("input[form], select[form], textarea[form]").Each(func(index int, item *goquery.Selection) {
			if fid, _ := item.Attr("form"); fid == id {
				add(item)
			}
		})
	}
	return formFields
}

// formOwner resolves the form owner of a control: the form attribute,
// matched by literal id (a CSS selector would misbehave on special
// characters), else the nearest ancestor form. A present form attribute
// reassociates the control: an empty or unmatched value means there is no
// form owner at all, reported as nil.
func formOwner(doc, item *goquery.Selection) *goquery.Selection {
	var form *goquery.Selection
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

// bodyButtonFormactionTagParser parses button formaction tags from the
// response. The formaction URL is always discovered; the form submission
// itself is only simulated when automatic form filling is enabled, asking d
// about fields the rules cannot fill
func bodyButtonFormactionTagParser(automaticFormFill bool, d decider.Decider) ResponseParserFunc {
	return func(resp *navigation.Response) (navigationRequests []*navigation.Request) {
		resp.Reader.Find("button[formaction]").Each(func(i int, item *goquery.Selection) {
			src, ok := item.Attr("formaction")
			if !ok || src == "" {
				return
			}
			actionURL := resp.AbsoluteURL(src)
			if actionURL == "" {
				return
			}

			// Without automatic form filling the formaction is only discovered
			// as a URL, never submitted. The same applies to buttons that cannot
			// be submitters: a disabled button cannot be activated, and while a
			// missing or invalid type defaults to submit, button and reset never
			// submit.
			buttonType := strings.ToLower(item.AttrOr("type", ""))
			_, disabled := item.Attr("disabled")
			if !automaticFormFill || disabled || buttonType == "button" || buttonType == "reset" {
				navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "button", "formaction", resp))
				return
			}

			// a button without a form owner submits nothing, so its formaction
			// is only discovered
			form := formOwner(resp.Reader.Selection, item)
			if form == nil {
				navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "button", "formaction", resp))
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

			req := &navigation.Request{
				Method:       method,
				URL:          actionURL,
				RootHostname: resp.RootHostname,
				Depth:        resp.Depth,
				Source:       resp.Resp.Request.URL.String(),
				Tag:          "button",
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
				isMultipartForm := method == http.MethodPost && strings.HasPrefix(encType, "multipart/")

				queryValuesWriter := urlutil.NewOrderedParams()
				queryValuesWriter.IncludeEquals = true
				var sb strings.Builder
				var multipartWriter *multipart.Writer
				if isMultipartForm {
					multipartWriter = multipart.NewWriter(&sb)
				}
				writeField := func(key, value string) {
					if key == "" {
						return
					}
					if isMultipartForm {
						_ = multipartWriter.WriteField(key, value)
					} else {
						queryValuesWriter.Set(key, value)
					}
				}

				formFields := collectFormControls(resp.Reader.Selection, form)
				dataMap := utils.FormFillSuggestionsWithDecider(deciderContext(resp), d, formFields)
				dataMap.Iterate(func(key, value string) bool {
					writeField(key, value)
					return true
				})
				// the activated submit button contributes its own name/value,
				// appended to the data set without replacing existing fields
				if name, ok := item.Attr("name"); ok && name != "" {
					value, _ := item.Attr("value")
					if isMultipartForm {
						_ = multipartWriter.WriteField(name, value)
					} else {
						queryValuesWriter.Add(name, value)
					}
				}

				switch method {
				case http.MethodGet:
					parsed, err := urlutil.Parse(actionURL)
					if err == nil {
						parsed.Params.Merge(queryValuesWriter.Encode())
						req.URL = parsed.String()
					}
				case http.MethodPost:
					req.Headers = make(map[string]string)
					if multipartWriter != nil {
						_ = multipartWriter.Close()
						req.Body = sb.String()
						req.Headers["Content-Type"] = multipartWriter.FormDataContentType()
					} else {
						req.Body = queryValuesWriter.Encode()
						req.Headers["Content-Type"] = "application/x-www-form-urlencoded"
					}
				}
			}
			navigationRequests = append(navigationRequests, req)
		})
		return
	}
}

// bodyHtmlManifestTagParser parses body manifest tag from response
func bodyHtmlManifestTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("html[manifest]").Each(func(i int, item *goquery.Selection) {
		src, ok := item.Attr("manifest")
		if ok && src != "" {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(src, resp.Resp.Request.URL.String(), "html", "manifest", resp))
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
	navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(docTypeNode.Attr[0].Val, resp.Resp.Request.URL.String(), "html", "doctype", resp))
	return
}

// bodyFormTagParser parses forms from response, asking d about fields the rules cannot fill
func bodyFormTagParser(d decider.Decider) ResponseParserFunc {
	return func(resp *navigation.Response) []*navigation.Request {
		return parseForms(deciderContext(resp), resp, d)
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

func parseForms(ctx context.Context, resp *navigation.Response, d decider.Decider) (navigationRequests []*navigation.Request) {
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
		method = strings.ToUpper(method)
		// dialog forms close the dialog without submitting; any invalid
		// method defaults to GET
		if method == "DIALOG" {
			return
		}
		if method != http.MethodGet && method != http.MethodPost {
			method = http.MethodGet
		}

		actionURL := resp.AbsoluteURL(href)
		if actionURL == "" {
			return
		}

		parsed, err := urlutil.Parse(actionURL)
		if err != nil {
			gologger.Warning().Msgf("bodyFormTagParser :failed to parse url %v got %v", actionURL, err)
			return
		}

		isMultipartForm := method == http.MethodPost && strings.HasPrefix(encType, "multipart/")

		queryValuesWriter := urlutil.NewOrderedParams()
		queryValuesWriter.IncludeEquals = true
		var sb strings.Builder
		var multipartWriter *multipart.Writer

		if isMultipartForm {
			multipartWriter = multipart.NewWriter(&sb)
		}

		// Get the form field suggestions for all controls associated with the form
		formFields := collectFormControls(resp.Reader.Selection, item)

		dataMap := utils.FormFillSuggestionsWithDecider(ctx, d, formFields)
		dataMap.Iterate(func(key, value string) bool {
			if key == "" {
				return true
			}
			if isMultipartForm {
				_ = multipartWriter.WriteField(key, value)
			} else {
				queryValuesWriter.Set(key, value)
			}
			return true
		})
		// a plain form submission is made by its default submitter, which
		// contributes its own name/value when it can be activated
		if submitter := defaultSubmitter(resp.Reader.Selection, item); submitter != nil && !strings.EqualFold(submitter.AttrOr("type", ""), "image") {
			_, disabled := submitter.Attr("disabled")
			if name, ok := submitter.Attr("name"); ok && name != "" && !disabled {
				value, _ := submitter.Attr("value")
				if isMultipartForm {
					_ = multipartWriter.WriteField(name, value)
				} else {
					queryValuesWriter.Add(name, value)
				}
			}
		}

		// Guess content-type
		var contentType string
		if multipartWriter != nil {
			_ = multipartWriter.Close()
			contentType = multipartWriter.FormDataContentType()
		} else {
			contentType = encType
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
			parsed.Params.Merge(queryValuesWriter.Encode())
			req.URL = parsed.String()
		case "POST":
			if multipartWriter != nil {
				req.Body = sb.String()
			} else {
				req.Body = queryValuesWriter.Encode()
			}
			req.Headers = make(map[string]string)
			req.Headers["Content-Type"] = contentType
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
		extracted := utils.ExtractRelativeEndpoints(header)
		for _, item := range extracted {
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(item, resp.Resp.Request.URL.String(), "meta", "refresh", resp))
		}
	})
	return
}

func bodyHtmxAttrParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	// exclude hx-delete
	resp.Reader.Find("[hx-get],[hx-post],[hx-put],[hx-patch]").Each(func(i int, item *goquery.Selection) {
		req := &navigation.Request{
			RootHostname: resp.RootHostname,
			Depth:        resp.Depth,
			Source:       resp.Resp.Request.URL.String(),
			Tag:          "htmx",
		}

		if hxGet, ok := item.Attr("hx-get"); ok && hxGet != "" {
			req.Method = http.MethodGet
			req.URL = resp.AbsoluteURL(hxGet)
			req.Attribute = "hx-get"
			navigationRequests = append(navigationRequests, req)
		}
		if hxPost, ok := item.Attr(("hx-post")); ok && hxPost != "" {
			req.Method = http.MethodPost
			req.URL = resp.AbsoluteURL(hxPost)
			req.Attribute = "hx-post"
			navigationRequests = append(navigationRequests, req)
		}
		if hxPut, ok := item.Attr(("hx-put")); ok && hxPut != "" {
			req.Method = http.MethodPut
			req.URL = resp.AbsoluteURL(hxPut)
			req.Attribute = "hx-put"
			navigationRequests = append(navigationRequests, req)
		}
		if hxPatch, ok := item.Attr(("hx-patch")); ok && hxPatch != "" {
			req.Method = http.MethodPatch
			req.URL = resp.AbsoluteURL(hxPatch)
			req.Attribute = "hx-patch"
			navigationRequests = append(navigationRequests, req)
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
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(item, resp.Resp.Request.URL.String(), "script", "text", resp))
		}
	})
	return
}

// scriptJSFileRegexParser parses relative endpoints from js file pages
func scriptJSFileRegexParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	// Only process javascript file based on path or content type
	// CSS, JS are supported for relative endpoint extraction.
	contentType := resp.Resp.Header.Get("Content-Type")
	if !stringsutil.HasSuffixAny(resp.Resp.Request.URL.Path, ".js", ".css") && !strings.Contains(contentType, "/javascript") {
		return
	}

	endpointsItems := utils.ExtractRelativeEndpoints(string(resp.Body))
	for _, item := range endpointsItems {
		navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(item, resp.Resp.Request.URL.String(), "js", "regex", resp))
	}
	return
}

// isTextualMediaType reports whether a parsed MIME type is worth regex-scraping
// for endpoints. Anything else is binary as far as this parser is concerned.
//
// Suffixes "+xml" / "+json" cover types such as image/svg+xml deliberately: an
// SVG is XML text carrying href/xlink:href and possibly a <script>, so it is a
// real endpoint source despite the image/ prefix.
func isTextualMediaType(mediaType string) bool {
	mediaType = strings.ToLower(mediaType)
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	switch mediaType {
	case "application/javascript", "application/x-javascript", "application/ecmascript",
		"application/json", "application/xml", "application/xhtml+xml":
		return true
	}
	return strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml")
}

// isTextualResponse reports whether resp's body should be regex-scraped for
// endpoints.
//
// The declared Content-Type decides it when there is one. When the server sent
// NONE -- or the generic application/octet-stream, which means the same thing
// in practice -- the body is sniffed rather than skipped: an untyped response
// is common on embedded servers and appliance interfaces, and refusing to scrape
// those would trade one silent coverage gap for another. http.DetectContentType
// identifies binary formats from their magic bytes, which is what this gate
// actually needs to exclude.
func isTextualResponse(resp *navigation.Response) bool {
	if resp == nil || resp.Resp == nil {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(resp.Resp.Header.Get("Content-Type"))
	if err != nil || mediaType == "" || strings.EqualFold(mediaType, "application/octet-stream") {
		if resp.Body == "" {
			return false
		}
		body := resp.Body
		if len(body) > sniffLen {
			body = body[:sniffLen]
		}
		mediaType, _, err = mime.ParseMediaType(http.DetectContentType([]byte(body)))
		if err != nil {
			return false
		}
	}
	return isTextualMediaType(mediaType)
}

// sniffLen is the prefix http.DetectContentType examines; anything beyond it is
// ignored by the algorithm, so there is no reason to copy more.
const sniffLen = 512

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

	endpoints := utils.ExtractBodyEndpoints(string(resp.Body))
	for _, item := range endpoints {
		navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(item, resp.Resp.Request.URL.String(), "html", "regex", resp))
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
				if len(match) < (v.Group + 1) {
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
