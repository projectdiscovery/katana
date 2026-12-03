package files

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/retryablehttp-go"
)

type visitFunc func(ctx context.Context, URL string) ([]*navigation.Request, error)

// ScopeValidator reports whether u is within the crawl scope of rootHostname.
type ScopeValidator func(u *url.URL, rootHostname string) bool

type KnownFiles struct {
	parsers    []visitFunc
	httpclient *retryablehttp.Client
}

// New returns a new known files parser instance. When a scope validator is
// provided, sitemaps referenced by robots.txt or sitemap index files are only
// requested, and their redirects only followed, within the crawl scope.
func New(httpclient *retryablehttp.Client, files string, scopeValidator ...ScopeValidator) *KnownFiles {
	parser := &KnownFiles{
		httpclient: httpclient,
	}
	var scope ScopeValidator
	if len(scopeValidator) > 0 && scopeValidator[0] != nil {
		scope = scopeValidator[0]
		checkRedirectScope(httpclient)
	}
	switch files {
	case "robotstxt":
		crawler := &robotsTxtCrawler{httpclient: httpclient, scope: scope}
		parser.parsers = append(parser.parsers, crawler.Visit)
	case "sitemapxml":
		crawler := &sitemapXmlCrawler{httpclient: httpclient, scope: scope}
		parser.parsers = append(parser.parsers, crawler.Visit)
	default:
		crawler := &robotsTxtCrawler{httpclient: httpclient, scope: scope}
		parser.parsers = append(parser.parsers, crawler.Visit)
		another := &sitemapXmlCrawler{httpclient: httpclient, scope: scope}
		parser.parsers = append(parser.parsers, another.Visit)
	}
	return parser
}

// redirectScopeKey holds the scope check applied to redirects of a request.
type redirectScopeKey struct{}

// checkRedirectScope makes the client stop at redirects whose destination is
// rejected by the scope check stored in the request context.
func checkRedirectScope(httpclient *retryablehttp.Client) {
	if httpclient == nil {
		return
	}
	for _, client := range []*http.Client{httpclient.HTTPClient, httpclient.HTTPClient2} {
		if client == nil {
			continue
		}
		next := client.CheckRedirect
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if inScope, ok := req.Context().Value(redirectScopeKey{}).(func(*url.URL) bool); ok && !inScope(req.URL) {
				return http.ErrUseLastResponse
			}
			if next != nil {
				return next(req, via)
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		}
	}
}

// Request requests all known files with visitors (backward-compatible, no context).
func (k *KnownFiles) Request(URL string) (navigationRequests []*navigation.Request, err error) {
	return k.RequestWithContext(context.Background(), URL)
}

// RequestWithContext requests all known files with context support.
// If ctx is nil, context.Background() is used.
func (k *KnownFiles) RequestWithContext(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for _, visitor := range k.parsers {
		navRequests, err := visitor(ctx, URL)
		if err != nil {
			return navigationRequests, err
		}
		navigationRequests = append(navigationRequests, navRequests...)
	}
	return
}
