package files

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
)

// maxSitemapDepth limits how deeply nested sitemap references
// (sitemap index files) are followed.
const maxSitemapDepth = 3

type sitemapXmlCrawler struct {
	httpclient *retryablehttp.Client
}

// Visit visits the provided URL with file crawlers
func (r *sitemapXmlCrawler) Visit(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	URL = strings.TrimSuffix(URL, "/")
	return r.crawl(ctx, fmt.Sprintf("%s/sitemap.xml", URL), 0)
}

// crawl fetches the sitemap at requestURL and returns navigation requests
// for its URLs. Nested sitemap references (sitemap index files) are fetched
// and parsed recursively up to maxSitemapDepth instead of being returned as
// crawl targets, so their URLs are discovered as well.
func (r *sitemapXmlCrawler) crawl(ctx context.Context, requestURL string, depth int) (navigationRequests []*navigation.Request, err error) {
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
		nestedRequests, err := r.crawl(ctx, nestedURL, depth+1)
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

func parseReader(reader io.Reader) (*sitemapStruct, error) {
	sitemap := sitemapStruct{}
	if err := xml.NewDecoder(reader).Decode(&sitemap); err != nil {
		return nil, errkit.Wrap(err, "sitemapcrawler: could not decode xml")
	}
	return &sitemap, nil
}
