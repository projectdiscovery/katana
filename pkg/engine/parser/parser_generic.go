//go:build !(386 || windows)

package parser

import (
	"fmt"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/decider"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
)

type Options struct {
	AutomaticFormFill      bool
	ScrapeJSLuiceResponses bool
	ScrapeJSResponses      bool
	DisableRedirects       bool
	// FormDecider classifies form fields the rules cannot, nil disables it
	FormDecider decider.Decider
	// AllowDestructiveActions lets a form be submitted to a target the
	// destructive gate refuses, as -allow-destructive-actions does in headless
	AllowDestructiveActions bool
	// NavigationOnly is set for an engine that loads every request as a page,
	// which cannot send a request body, so GraphQL operations are left out
	NavigationOnly bool
}

func (p *Parser) InitWithOptions(options *Options) {
	// formaction buttons are always discovered; the submission simulation
	// itself is gated on AutomaticFormFill inside the parser
	*p = append(*p, responseParser{bodyParser, bodyButtonFormactionTagParser(options.AutomaticFormFill, options.FormDecider, options.AllowDestructiveActions)})
	if options.AutomaticFormFill {
		*p = append(*p, responseParser{bodyParser, bodyFormTagParser(options.FormDecider, options.AllowDestructiveActions)})
	}
	if options.ScrapeJSLuiceResponses {
		*p = append(*p, responseParser{bodyParser, scriptContentJsluiceParser})
		*p = append(*p, responseParser{contentParser, scriptJSFileJsluiceParser})
		if !options.ScrapeJSResponses {
			*p = append(*p, responseParser{contentParser, viteMapDepsParser})
		}
	}
	if options.ScrapeJSResponses {
		*p = append(*p, responseParser{bodyParser, scriptContentRegexParser})
		*p = append(*p, responseParser{contentParser, scriptJSFileSourceMapParser})
		*p = append(*p, responseParser{contentParser, scriptJSFileRegexParser})
		*p = append(*p, responseParser{contentParser, webpackChunkParser})
		if !options.NavigationOnly {
			*p = append(*p, responseParser{contentParser, graphQLOperationParser})
		}
		*p = append(*p, responseParser{contentParser, viteMapDepsParser})
		*p = append(*p, responseParser{contentParser, sourceMapParser})
		*p = append(*p, responseParser{contentParser, bodyScrapeEndpointsParser})
	}
	if options.ScrapeJSResponses || options.ScrapeJSLuiceResponses {
		*p = append(*p, responseParser{contentParser, nextBuildManifestParser})
	}
	if !options.DisableRedirects {
		*p = append(*p, responseParser{headerParser, headerLocationParser})
	}
}

// scriptContentJsluiceParser parses script content endpoints using jsluice from response
func scriptContentJsluiceParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("script").Each(func(i int, item *goquery.Selection) {
		text := item.Text()
		if text == "" {
			return
		}

		endpointItems := utils.ExtractJsluiceEndpoints(text)
		for _, item := range endpointItems {
			navigationRequests = append(navigationRequests, newDocumentRequest(item.Endpoint, "script", fmt.Sprintf("jsluice-%s", item.Type), resp))
		}
	})
	return
}

// scriptJSFileJsluiceParser parses endpoints using jsluice from js file pages
func scriptJSFileJsluiceParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	// Only process javascript file based on path or content type.
	// CSS is skipped first: jsluice finds nothing in it and its JS parser blows up on large stylesheets.
	// A .css path wins over a JavaScript content type, including a mislabeled stylesheet.
	if utils.IsNextBuildManifest(resp.Resp.Request.URL.Path) {
		return
	}
	path := strings.ToLower(resp.Resp.Request.URL.Path)
	if strings.HasSuffix(path, ".css") {
		return
	}
	contentType := resp.Resp.Header.Get("Content-Type")
	if !strings.HasSuffix(path, ".js") && !isJavaScriptContentType(contentType) {
		return
	}
	// Skip common js libraries
	if utils.IsPathCommonJSLibraryFile(resp.Resp.Request.URL.Path) {
		return
	}

	endpointsItems := utils.ExtractJsluiceEndpoints(withoutViteDeps(resp))
	for _, item := range endpointsItems {
		navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(item.Endpoint, resp.Resp.Request.URL.String(), "js", fmt.Sprintf("jsluice-%s", item.Type), resp))
	}
	return
}
