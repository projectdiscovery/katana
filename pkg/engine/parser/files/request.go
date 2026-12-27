package files

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
)

type visitFunc func(ctx context.Context, URL string) ([]*navigation.Request, error)

// ScopeValidator reports whether u is within the crawl scope of rootHostname.
type ScopeValidator func(u *url.URL, rootHostname string) bool

type KnownFiles struct {
	parsers    []visitFunc
	httpclient *retryablehttp.Client
	limit      *requestLimit
	hooks      *requestHooks
	cache      *bodyCache
	robots     *robotsTxtCrawler
	git        *gitIndexCrawler
	dsStore    *dsStoreCrawler
	wellKnown  *wellKnownCrawler
	llmsTxt    *llmsTxtCrawler
}

// RequestLimiter is called before each sitemap referenced by robots.txt or a
// sitemap index is fetched, and before each folder's .DS_Store is fetched, so
// the caller can apply its request limits (rate limit, delay, backoff). It
// returns an error to abort the fetch, for example when ctx is done.
type RequestLimiter func(ctx context.Context, u *url.URL) error

// requestLimit is shared by the crawlers of one KnownFiles instance so the
// limiter can be set after they are built.
type requestLimit struct {
	fn RequestLimiter
}

func (l *requestLimit) wait(ctx context.Context, rawURL string) error {
	if l == nil || l.fn == nil {
		return nil
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	return l.fn(ctx, parsed)
}

// requestHooks are applied to every request the known-file crawlers make and to
// every response they get: the crawl's own headers and cookies go out on a
// known file the same way they go out on a page, and a throttle the host sends
// is reported to the crawl instead of being dropped with the status.
type requestHooks struct {
	decorate func(*retryablehttp.Request)
	observe  func(*http.Response)
}

// build makes a GET request for rawURL with the hooks applied.
func (h *requestHooks) build(ctx context.Context, rawURL string) (*retryablehttp.Request, error) {
	req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", utils.WebUserAgent())
	if h != nil && h.decorate != nil {
		h.decorate(req)
	}
	return req, nil
}

// saw reports a response to the crawl.
func (h *requestHooks) saw(resp *http.Response) {
	if h == nil || h.observe == nil || resp == nil {
		return
	}
	h.observe(resp)
}

// SetRequestDecorator sets the function applied to every request the known-file
// crawlers make, so they carry the crawl's headers and cookies.
func (k *KnownFiles) SetRequestDecorator(decorate func(*retryablehttp.Request)) {
	k.hooks.decorate = decorate
}

// SetResponseObserver sets the function told about every response the
// known-file crawlers get, so a throttle reaches the crawl's host pacing.
func (k *KnownFiles) SetResponseObserver(observe func(*http.Response)) {
	k.hooks.observe = observe
}

// SetMaxBodySize tightens how much of a robots.txt is read. RFC 9309 asks for
// at least 500 KiB, so this can only lower the cap, never raise it.
func (k *KnownFiles) SetMaxBodySize(maxBodySize int) {
	if k.robots != nil {
		k.robots.maxBodySize = maxBodySize
	}
	if k.git != nil {
		k.git.maxBodySize = maxBodySize
	}
	if k.dsStore != nil {
		k.dsStore.maxBodySize = maxBodySize
	}
	if k.wellKnown != nil {
		k.wellKnown.maxBodySize = maxBodySize
	}
	if k.llmsTxt != nil {
		k.llmsTxt.maxBodySize = maxBodySize
	}
}

// SetRequestLimiter sets the limiter applied before every referenced sitemap
// fetch and every .DS_Store folder fetch below the root.
func (k *KnownFiles) SetRequestLimiter(limiter RequestLimiter) {
	k.limit.fn = limiter
}

// New returns a new known files parser instance. When a scope validator is
// provided, sitemaps referenced by robots.txt or sitemap index files are only
// requested, and their redirects only followed, within the crawl scope.
func New(httpclient *retryablehttp.Client, files string, scopeValidator ...ScopeValidator) *KnownFiles {
	parser := &KnownFiles{
		httpclient: httpclient,
		limit:      &requestLimit{},
		hooks:      &requestHooks{},
		cache:      newBodyCache(),
	}
	var scope ScopeValidator
	if len(scopeValidator) > 0 && scopeValidator[0] != nil {
		scope = scopeValidator[0]
		checkRedirectScope(httpclient)
	}
	switch files {
	case "robotstxt":
		crawler := &robotsTxtCrawler{httpclient: httpclient, scope: scope, limit: parser.limit, hooks: parser.hooks, cache: parser.cache}
		parser.robots = crawler
		parser.parsers = append(parser.parsers, crawler.Visit)
	case "sitemapxml":
		crawler := &sitemapXmlCrawler{httpclient: httpclient, scope: scope, limit: parser.limit, hooks: parser.hooks, cache: parser.cache}
		parser.parsers = append(parser.parsers, crawler.Visit)
	case "git":
		parser.git = &gitIndexCrawler{httpclient: httpclient, scope: scope, hooks: parser.hooks, limit: parser.limit, cache: parser.cache}
		parser.parsers = append(parser.parsers, parser.git.Visit)
	case "dsstore":
		parser.dsStore = &dsStoreCrawler{httpclient: httpclient, scope: scope, limit: parser.limit, hooks: parser.hooks, cache: parser.cache}
		parser.parsers = append(parser.parsers, parser.dsStore.Visit)
	case "wellknown":
		parser.wellKnown = &wellKnownCrawler{httpclient: httpclient, scope: scope, hooks: parser.hooks, limit: parser.limit, cache: parser.cache}
		parser.parsers = append(parser.parsers, parser.wellKnown.Visit)
	case "llmstxt":
		parser.llmsTxt = &llmsTxtCrawler{httpclient: httpclient, scope: scope, hooks: parser.hooks, limit: parser.limit, cache: parser.cache}
		parser.parsers = append(parser.parsers, parser.llmsTxt.Visit)
	default:
		crawler := &robotsTxtCrawler{httpclient: httpclient, scope: scope, limit: parser.limit, hooks: parser.hooks, cache: parser.cache}
		parser.robots = crawler
		parser.parsers = append(parser.parsers, crawler.Visit)
		// git, .DS_Store, the well-known files and llms.txt go before sitemap.xml:
		// a missing sitemap is an error, and the first error ends
		// RequestWithContext
		parser.git = &gitIndexCrawler{httpclient: httpclient, scope: scope, hooks: parser.hooks, limit: parser.limit, cache: parser.cache}
		parser.parsers = append(parser.parsers, parser.git.Visit)
		parser.dsStore = &dsStoreCrawler{httpclient: httpclient, scope: scope, limit: parser.limit, hooks: parser.hooks, cache: parser.cache}
		parser.parsers = append(parser.parsers, parser.dsStore.Visit)
		parser.wellKnown = &wellKnownCrawler{httpclient: httpclient, scope: scope, hooks: parser.hooks, limit: parser.limit, cache: parser.cache}
		parser.parsers = append(parser.parsers, parser.wellKnown.Visit)
		parser.llmsTxt = &llmsTxtCrawler{httpclient: httpclient, scope: scope, hooks: parser.hooks, limit: parser.limit, cache: parser.cache}
		parser.parsers = append(parser.parsers, parser.llmsTxt.Visit)
		another := &sitemapXmlCrawler{httpclient: httpclient, scope: scope, limit: parser.limit, hooks: parser.hooks, cache: parser.cache}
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
			if next != nil {
				if err := next(req, via); err != nil {
					return err
				}
			}
			// the scope is checked on the URL the request is made to, after the
			// hop has been resolved: a Location that reads as a path can name
			// another host once its backslash is read as a slash
			if inScope, ok := req.Context().Value(redirectScopeKey{}).(func(*url.URL) bool); ok && !inScope(req.URL) {
				return http.ErrUseLastResponse
			}
			if next == nil && len(via) >= 10 {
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
	// one set for the whole run, so robots.txt and sitemap.xml do not fetch
	// the same sitemap twice
	ctx = withFetchedSitemaps(ctx)
	ctx = withThrottleRun(ctx)
	for _, visitor := range k.parsers {
		// a host that kept throttling after its own wait: the rest of the
		// files are left for the crawl, which paces itself by the host's wait
		if throttledRun(ctx) {
			return navigationRequests, nil
		}
		navRequests, err := visitor(ctx, URL)
		navigationRequests = append(navigationRequests, navRequests...)
		if err != nil {
			if throttledRun(ctx) {
				return navigationRequests, nil
			}
			return navigationRequests, err
		}
	}
	return
}

// userinfoPrefix returns the "user:pass@" part of a URL, or "" when it has
// none, so requests built from the origin keep the credentials of the seed.
func userinfoPrefix(u *url.URL) string {
	if u.User == nil {
		return ""
	}
	return u.User.String() + "@"
}

// originURL returns the scheme, credentials and host of the seed URL.
// robots.txt and sitemap.xml are looked up at the root of the origin, so a seed
// such as https://example.com/app/?a=1 must not become /app/?a=1/robots.txt.
func originURL(URL string) string {
	if u, err := url.Parse(URL); err == nil && u.Scheme != "" && u.Host != "" {
		return u.Scheme + "://" + userinfoPrefix(u) + u.Host
	}
	return strings.TrimSuffix(URL, "/")
}
