package files

import (
	"context"
	"encoding/xml"
	"io"
	"net/http"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
)

// maxSitemapDepth bounds how deep sitemap indexes are followed into nested
// sitemaps, so a sitemap loop cannot recurse forever.
const maxSitemapDepth = 4

type sitemapXmlCrawler struct {
	httpclient *retryablehttp.Client
}

// Visit visits the provided URL with file crawlers
func (r *sitemapXmlCrawler) Visit(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	URL = strings.TrimSuffix(URL, "/")
	return r.crawl(ctx, URL+"/sitemap.xml", 0, map[string]struct{}{})
}

// crawl fetches the sitemap at requestURL and returns navigation requests for
// every URL it lists, recursing into nested sitemaps up to maxSitemapDepth.
func (r *sitemapXmlCrawler) crawl(ctx context.Context, requestURL string, depth int, seen map[string]struct{}) (navigationRequests []*navigation.Request, err error) {
	if _, ok := seen[requestURL]; ok {
		return nil, nil
	}
	seen[requestURL] = struct{}{}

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

	urls, nested, err := r.parseReader(resp.Body, resp)
	if err != nil {
		return nil, errkit.Wrap(err, "sitemapcrawler: could not parse sitemap")
	}
	navigationRequests = append(navigationRequests, urls...)
	if depth >= maxSitemapDepth {
		return navigationRequests, nil
	}
	for _, loc := range nested {
		// a relative loc resolves against the sitemap that references it
		absLoc := resp.Request.URL.String()
		if parsed, perr := resp.Request.URL.Parse(loc); perr == nil {
			absLoc = parsed.String()
		}
		nestedRequests, nerr := r.crawl(ctx, absLoc, depth+1, seen)
		if nerr != nil {
			gologger.Warning().Msgf("sitemapcrawler: could not parse nested sitemap %s: %s\n", absLoc, nerr)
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

// parseReader decodes one sitemap document. It returns navigation requests
// for the <url> entries and the raw locations of the nested <sitemap>
// entries, which the caller fetches and parses recursively.
func (r *sitemapXmlCrawler) parseReader(reader io.Reader, resp *http.Response) (navigationRequests []*navigation.Request, nested []string, err error) {
	sitemap := sitemapStruct{}
	if err := xml.NewDecoder(reader).Decode(&sitemap); err != nil {
		return nil, nil, errkit.Wrap(err, "sitemapcrawler: could not decode xml")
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
	for _, url := range sitemap.Sitemap {
		if loc := strings.Trim(url.Loc, " \t\n"); loc != "" {
			nested = append(nested, loc)
		}
	}
	return navigationRequests, nested, nil
}
