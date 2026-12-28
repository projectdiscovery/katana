package files

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
)

// maxRobotsSize caps how much of a robots.txt is read. RFC 9309 asks crawlers
// to parse at least 500 KiB, and a longer file may be cut.
const maxRobotsSize = 512 << 10

type robotsTxtCrawler struct {
	httpclient  *retryablehttp.Client
	scope       ScopeValidator
	limit       *requestLimit
	maxBodySize int
	hooks       *requestHooks
	cache       *bodyCache
}

// Visit visits the provided URL with file crawlers
func (r *robotsTxtCrawler) Visit(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	URL = originURL(URL)
	// the seed fetch must stay in scope across redirects, the same way
	// referenced sitemaps are scoped: otherwise a cross-origin redirect on
	// /robots.txt feeds an attacker's directives into the results
	if r.scope != nil {
		root := rootHostname(URL)
		ctx = context.WithValue(ctx, redirectScopeKey{}, func(u *url.URL) bool {
			return r.scope(u, root)
		})
	}
	requestURL := fmt.Sprintf("%s/robots.txt", URL)
	sizeLimit := r.robotsSizeLimit()
	// one robots.txt per origin serves every seed on that host, and the cache
	// waits for the crawl's request limits only when it has to fetch
	file, err := r.cache.fetch(ctx, r.httpclient, r.hooks, r.limit, requestURL, sizeLimit+1)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		// a connection dropped mid-read still leaves the bytes before it, and
		// they carry the directives that came before the drop: only a fetch
		// that produced nothing at all fails the file
		if file == nil {
			return nil, errkit.Wrap(err, "robotscrawler: could not do request")
		}
	}
	// a file the cache already had comes back without an error, so the cancel
	// is checked here as well, before a non-2xx cached answer returns early
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	// the body of an error or redirect response is not a robots.txt
	if file == nil || !file.ok() {
		return nil, nil
	}
	resp := file.response()
	body := file.body
	// a body that was cut mid-read can end in half a directive, and half a
	// directive is not one: the unfinished last line is dropped with the bytes
	// that never arrived
	if file.truncated {
		body = dropPartialLine(body)
	}
	// cut on the raw bytes: normalizing first can shrink an over-cap body
	// below the cap and keep a partial last line
	body = normalizeRobotsText(dropCutLine(body, sizeLimit))
	navigationRequests, err = r.parseReader(bytes.NewReader(body), resp, sizeLimit)
	if err != nil {
		return nil, err
	}

	// robots.txt can declare sitemap locations via "Sitemap:" directives;
	// fetch and parse them so their URLs are discovered as well.
	sitemapCrawler := &sitemapXmlCrawler{httpclient: r.httpclient, scope: r.scope, limit: r.limit, hooks: r.hooks, cache: r.cache}
	ctx = withFetchedSitemaps(ctx)
	root := rootHostname(URL)
	for _, sitemapURL := range parseSitemapDirectives(body) {
		if err := ctx.Err(); err != nil {
			return navigationRequests, err
		}
		sitemapRequests, err := sitemapCrawler.crawlReferenced(ctx, sitemapURL, root, 0)
		if err != nil {
			// skip sitemaps that are out of scope or cannot be fetched or parsed
			continue
		}
		navigationRequests = append(navigationRequests, sitemapRequests...)
	}
	return navigationRequests, nil
}

// robotsSizeLimit is the most of a robots.txt that is read. RFC 9309 asks
// crawlers to parse at least 500 KiB, so maxRobotsSize is the floor; a smaller
// -max-response-size tightens it, a larger one cannot widen it.
func (r *robotsTxtCrawler) robotsSizeLimit() int {
	if r.maxBodySize > 0 && r.maxBodySize < maxRobotsSize {
		return r.maxBodySize
	}
	return maxRobotsSize
}

// normalizeRobotsText reads a robots.txt body the way RFC 9309 does: a leading
// UTF-8 byte order mark is ignored, and a line ends at CRLF, LF or a lone CR.
// Without it a BOM hides the first directive of the file, and a file with CR
// line endings is one long line whose rules run together.
func normalizeRobotsText(body []byte) []byte {
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	body = bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(body, []byte("\r"), []byte("\n"))
}

// dropPartialLine removes the unfinished last line of a body that was cut
// mid-read: half a directive is not a directive.
func dropPartialLine(body []byte) []byte {
	if i := bytes.LastIndexAny(body, "\r\n"); i >= 0 {
		return body[:i+1]
	}
	return nil
}

// dropCutLine trims a body that was cut by the size cap (it is read one byte
// past the cap to tell) back to its last complete line: the end of a cut line
// is missing, so "Disallow: /abcdef" cut to "Disallow: /a" would report a path
// the file never listed. A body that ends within the cap is complete and is
// kept as is, including a last line without a newline.
func dropCutLine(body []byte, sizeLimit int) []byte {
	if len(body) <= sizeLimit {
		return body
	}
	body = body[:sizeLimit]
	// a line ends at LF, CRLF or a lone CR
	if i := bytes.LastIndexAny(body, "\r\n"); i >= 0 {
		return body[:i+1]
	}
	return nil
}

// parseSitemapDirectives returns the URLs declared via "Sitemap:" directives.
func parseSitemapDirectives(body []byte) []string {
	var urls []string
	scanner := bufio.NewScanner(bytes.NewReader(body))
	// the default limit of 64KB per line ends the scan at the first longer line
	scanner.Buffer(nil, maxRobotsSize+1)
	for scanner.Scan() {
		splitted := strings.SplitN(scanner.Text(), ":", 2)
		if len(splitted) < 2 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(splitted[0]), "sitemap") {
			value := splitted[1]
			// a raw # starts a comment; an encoded %23 is part of the URL
			if i := strings.Index(value, "#"); i >= 0 {
				value = value[:i]
			}
			if value = strings.TrimSpace(value); value != "" {
				urls = append(urls, value)
			}
		}
	}
	return urls
}

func (r *robotsTxtCrawler) parseReader(reader io.Reader, resp *http.Response, sizeLimit int) (navigationRequests []*navigation.Request, err error) {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(nil, sizeLimit+1)
	for scanner.Scan() {
		text := scanner.Text()
		splitted := strings.SplitN(text, ":", 2)
		if len(splitted) < 2 {
			continue
		}
		directive := strings.ToLower(strings.TrimSpace(splitted[0]))
		// an unknown field whose name merely starts with allow, such as
		// "allowance", is not a directive and must be ignored (RFC 9309)
		if directive == "allow" || directive == "disallow" {
			value := robotsPathValue(splitted[1])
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
	// a line that does not fit the buffer ends the scan; reporting it beats
	// returning the rules of a file that was only partly read
	if err := scanner.Err(); err != nil {
		return nil, errkit.Wrap(err, "robotscrawler: could not parse robots.txt")
	}
	return
}

// robotsPathValue returns the crawlable path of an Allow or Disallow rule
// value. robots.txt rules are patterns: a trailing comment is not part of the
// path, "$" anchors the end of the URL and "*" matches any characters, so
// none of them can be requested literally. A pattern is reduced to the path
// before its first wildcard, which is the part that exists on the server.
// A pattern with no literal prefix, such as "/*.json$", is left as "/".
func robotsPathValue(value string) string {
	if i := strings.Index(value, "#"); i >= 0 {
		value = value[:i]
	}
	value = strings.TrimSpace(value)
	if i := strings.IndexByte(value, '*'); i >= 0 {
		value = value[:i]
	}
	return strings.TrimSuffix(value, "$")
}
