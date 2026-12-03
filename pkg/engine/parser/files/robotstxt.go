package files

import (
	"bufio"
	"context"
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

type robotsTxtCrawler struct {
	httpclient *retryablehttp.Client
}

// Visit visits the provided URL with file crawlers
func (r *robotsTxtCrawler) Visit(ctx context.Context, URL string) ([]*navigation.Request, error) {
	URL = strings.TrimSuffix(URL, "/")
	requestURL := fmt.Sprintf("%s/robots.txt", URL)
	req, err := retryablehttp.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return nil, errkit.Wrap(err, "robotscrawler: could not create request")
	}
	req.Header.Set("User-Agent", utils.WebUserAgent())

	resp, err := r.httpclient.Do(req)
	if err != nil {
		return nil, errkit.Wrap(err, "robotscrawler: could not do request")
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			gologger.Error().Msgf("Error closing response body: %v\n", err)
		}
	}()

	return r.parseReader(resp.Body, resp)
}

func (r *robotsTxtCrawler) parseReader(reader io.Reader, resp *http.Response) (navigationRequests []*navigation.Request, err error) {
	var sitemaps []string
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		text := scanner.Text()
		splitted := strings.SplitN(text, ":", 2)
		if len(splitted) < 2 {
			continue
		}
		directive := strings.ToLower(strings.TrimSpace(splitted[0]))
		switch {
		case directive == "sitemap":
			// Sitemap: directives point at sitemaps to crawl like known files
			value := strings.TrimSpace(splitted[1])
			if value == "" {
				continue
			}
			if parsed, perr := resp.Request.URL.Parse(value); perr == nil {
				sitemaps = append(sitemaps, parsed.String())
			}
		case strings.HasPrefix(directive, "allow") || strings.EqualFold(directive, "disallow"):
			value := strings.TrimSpace(splitted[1])
			if value == "" {
				continue
			}
			navResp := &navigation.Response{
				Depth:      2,
				Resp:       resp,
				StatusCode: resp.StatusCode,
				Headers:    utils.FlattenHeaders(resp.Header),
			}
			navRequest := navigation.NewNavigationRequestURLFromResponse(value, resp.Request.URL.String(), "file", "robotstxt", navResp)
			navigationRequests = append(navigationRequests, navRequest)
		}
	}
	// follow the declared sitemaps and queue every URL they list
	if r.httpclient == nil {
		return
	}
	for _, sitemapURL := range sitemaps {
		crawler := &sitemapXmlCrawler{httpclient: r.httpclient}
		sitemapRequests, serr := crawler.crawl(resp.Request.Context(), sitemapURL, 0, map[string]struct{}{})
		if serr != nil {
			gologger.Warning().Msgf("robotscrawler: could not parse sitemap %s: %s\n", sitemapURL, serr)
			continue
		}
		navigationRequests = append(navigationRequests, sitemapRequests...)
	}
	return
}
