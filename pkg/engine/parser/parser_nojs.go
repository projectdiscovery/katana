//go:build windows || 386

package parser

import "github.com/projectdiscovery/katana/pkg/decider"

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
	if options.ScrapeJSLuiceResponses && !options.ScrapeJSResponses {
		*p = append(*p, responseParser{contentParser, viteMapDepsParser})
	}
	if options.ScrapeJSResponses {
		*p = append(*p, responseParser{bodyParser, scriptContentRegexParser})
		*p = append(*p, responseParser{contentParser, scriptJSFileSourceMapParser})
		*p = append(*p, responseParser{contentParser, scriptJSFileRegexParser})
		*p = append(*p, responseParser{contentParser, nextBuildManifestParser})
		*p = append(*p, responseParser{contentParser, webpackChunkParser})
		if !options.NavigationOnly {
			*p = append(*p, responseParser{contentParser, graphQLOperationParser})
		}
		*p = append(*p, responseParser{contentParser, viteMapDepsParser})
		*p = append(*p, responseParser{contentParser, sourceMapParser})
		*p = append(*p, responseParser{contentParser, bodyScrapeEndpointsParser})
	}
	if !options.DisableRedirects {
		*p = append(*p, responseParser{headerParser, headerLocationParser})
	}
}
