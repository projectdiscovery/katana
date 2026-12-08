package files

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
	urlutil "github.com/projectdiscovery/utils/url"
)

// maxSitemapDepth limits how deeply nested sitemap references
// (sitemap index files) are followed.
const maxSitemapDepth = 3

// errOutOfScope is returned when a referenced sitemap is outside the crawl scope.
var errOutOfScope = errors.New("sitemapcrawler: sitemap is out of scope")

type sitemapXmlCrawler struct {
	httpclient *retryablehttp.Client
	scope      ScopeValidator
	limit      *requestLimit
}

// Visit visits the provided URL with file crawlers
func (r *sitemapXmlCrawler) Visit(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	seedSitemap := seedPathSitemapURL(URL)
	URL = originURL(URL)
	root := rootHostname(URL)
	// scope the seed fetch's redirects the same way referenced sitemaps are
	// scoped: a cross-origin redirect must not feed another origin's sitemap
	// into the results
	if r.scope != nil {
		ctx = context.WithValue(ctx, redirectScopeKey{}, func(u *url.URL) bool {
			return r.scope(u, root)
		})
	}
	navigationRequests, err = r.crawl(ctx, fmt.Sprintf("%s/sitemap.xml", URL), root, 0)
	if seedSitemap == "" {
		return navigationRequests, err
	}
	// a seed with a path also gets the sitemap under that path, such as
	// /app/sitemap.xml, next to the one at the root. One of them being
	// missing is not an error as long as the other one was read.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return navigationRequests, ctxErr
	}
	seedRequests, seedErr := r.crawl(ctx, seedSitemap, root, 0)
	navigationRequests = append(navigationRequests, seedRequests...)
	if seedErr == nil {
		err = nil
	}
	return navigationRequests, err
}

// seedPathSitemapURL returns the sitemap.xml under the path of the seed URL,
// without its query or fragment, or "" when the seed has no path beyond the
// root.
func seedPathSitemapURL(URL string) string {
	u, err := url.Parse(URL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	if path == "" {
		return ""
	}
	return u.Scheme + "://" + userinfoPrefix(u) + u.Host + path + "/sitemap.xml"
}

// rootHostname returns the hostname of the seed URL used for scope checks.
func rootHostname(URL string) string {
	parsed, err := urlutil.Parse(URL)
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

// crawlReferenced fetches a sitemap referenced by robots.txt or a sitemap
// index. The sitemap is only requested, and its redirects only followed,
// when they are within the crawl scope of the seed.
func (r *sitemapXmlCrawler) crawlReferenced(ctx context.Context, requestURL, root string, depth int) ([]*navigation.Request, error) {
	if r.scope != nil {
		parsed, err := url.Parse(requestURL)
		if err != nil || !r.scope(parsed, root) {
			return nil, errOutOfScope
		}
		ctx = context.WithValue(ctx, redirectScopeKey{}, func(u *url.URL) bool {
			return r.scope(u, root)
		})
	}
	// do not spend a request slot on a sitemap that crawl would skip
	if depth > maxSitemapDepth {
		return nil, nil
	}
	if err := r.limit.wait(ctx, requestURL); err != nil {
		return nil, err
	}
	return r.crawl(ctx, requestURL, root, depth)
}

// crawl fetches the sitemap at requestURL and returns navigation requests
// for its URLs. Nested sitemap references (sitemap index files) are fetched
// and parsed recursively up to maxSitemapDepth instead of being returned as
// crawl targets, so their URLs are discovered as well.
func (r *sitemapXmlCrawler) crawl(ctx context.Context, requestURL, root string, depth int) (navigationRequests []*navigation.Request, err error) {
	if depth > maxSitemapDepth {
		return nil, nil
	}
	req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return nil, errkit.Wrap(err, "sitemapcrawler: could not create request")
	}
	req.Header.Set("User-Agent", utils.WebUserAgent())

	resp, err := r.httpclient.Do(req)
	if err != nil {
		return nil, errkit.Wrap(err, "sitemapcrawler: could not do request")
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			gologger.Error().Msgf("Error closing response body: %v\n", err)
		}
	}()

	sitemap, err := parseReader(resp.Body)
	if err != nil {
		return nil, errkit.Wrap(err, "sitemapcrawler: could not parse sitemap")
	}
	for _, url := range sitemap.URLs {
		navResp := &navigation.Response{
			Depth:      2,
			Resp:       resp,
			StatusCode: resp.StatusCode,
			Headers:    utils.FlattenHeaders(resp.Header),
		}
		navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(strings.Trim(url.Loc, " \t\n"), resp.Request.URL.String(), "file", "sitemapxml", navResp))
	}
	for _, nested := range sitemap.Sitemap {
		nestedURL := strings.Trim(nested.Loc, " \t\n")
		if nestedURL == "" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return navigationRequests, err
		}
		nestedRequests, err := r.crawlReferenced(ctx, nestedURL, root, depth+1)
		if errors.Is(err, errOutOfScope) {
			// return out of scope entries without visiting them so they
			// can still be displayed as out of scope results
			navResp := &navigation.Response{
				Depth:      2,
				Resp:       resp,
				StatusCode: resp.StatusCode,
				Headers:    utils.FlattenHeaders(resp.Header),
			}
			navigationRequests = append(navigationRequests, navigation.NewNavigationRequestURLFromResponse(nestedURL, resp.Request.URL.String(), "file", "sitemapxml", navResp))
			continue
		}
		if err != nil {
			// skip nested sitemaps that cannot be fetched or parsed
			continue
		}
		navigationRequests = append(navigationRequests, nestedRequests...)
	}
	return navigationRequests, nil
}

type sitemapStruct struct {
	URLs    []parsedURL `xml:"url"`
	Sitemap []parsedURL `xml:"sitemap"`
}

type parsedURL struct {
	Loc string `xml:"loc"`
}

// maxSitemapSize caps the decompressed size of a gzip sitemap file
// (the sitemap protocol limits a sitemap to 50MB uncompressed).
const maxSitemapSize = 50 << 20

func parseReader(reader io.Reader) (*sitemapStruct, error) {
	buffered := bufio.NewReader(reader)
	// a .xml.gz sitemap can be served as a gzip file without a
	// Content-Encoding header, so HTTP decompression does not decode it
	if magic, err := buffered.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(buffered)
		if err != nil {
			return nil, errkit.Wrap(err, "sitemapcrawler: could not read gzip sitemap")
		}
		defer func() { _ = gz.Close() }()
		reader = io.LimitReader(gz, maxSitemapSize)
	} else {
		reader = buffered
	}
	sitemap := sitemapStruct{}
	if err := xml.NewDecoder(reader).Decode(&sitemap); err != nil {
		return nil, errkit.Wrap(err, "sitemapcrawler: could not decode xml")
	}
	return &sitemap, nil
}
