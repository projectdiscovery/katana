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

// fetchedSitemapsKey carries the set of sitemap URLs already fetched for one
// known files run. A sitemap index can list itself, or sitemaps that list each
// other, and each reference would otherwise be fetched again at every level.
type fetchedSitemapsKey struct{}

// withFetchedSitemaps adds an empty set to ctx unless it holds one. The
// crawlers fetch sequentially, so the set needs no lock.
func withFetchedSitemaps(ctx context.Context) context.Context {
	if _, ok := ctx.Value(fetchedSitemapsKey{}).(map[string]struct{}); ok {
		return ctx
	}
	return context.WithValue(ctx, fetchedSitemapsKey{}, map[string]struct{}{})
}

// firstFetch reports whether requestURL has not been fetched yet, and records it.
func firstFetch(ctx context.Context, requestURL string) bool {
	fetched, ok := ctx.Value(fetchedSitemapsKey{}).(map[string]struct{})
	if !ok {
		return true
	}
	if _, seen := fetched[requestURL]; seen {
		return false
	}
	fetched[requestURL] = struct{}{}
	return true
}

type sitemapXmlCrawler struct {
	httpclient *retryablehttp.Client
	scope      ScopeValidator
	limit      *requestLimit
}

// Visit visits the provided URL with file crawlers
func (r *sitemapXmlCrawler) Visit(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	URL = strings.TrimSuffix(URL, "/")
	ctx = withFetchedSitemaps(ctx)
	root := rootHostname(URL)
	// scope the seed fetch's redirects the same way referenced sitemaps are
	// scoped: a cross-origin redirect must not feed another origin's sitemap
	// into the results
	if r.scope != nil {
		ctx = context.WithValue(ctx, redirectScopeKey{}, func(u *url.URL) bool {
			return r.scope(u, root)
		})
	}
	seed := fmt.Sprintf("%s/sitemap.xml", URL)
	firstFetch(ctx, seed)
	return r.crawl(ctx, seed, root, 0)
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
	// a sitemap that was already fetched has already given its URLs
	if !firstFetch(ctx, requestURL) {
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
		// the same cap as a decompressed file: a sitemap is at most 50MB
		reader = io.LimitReader(buffered, maxSitemapSize)
	}
	sitemap := sitemapStruct{}
	if err := xml.NewDecoder(reader).Decode(&sitemap); err != nil {
		return nil, errkit.Wrap(err, "sitemapcrawler: could not decode xml")
	}
	return &sitemap, nil
}
