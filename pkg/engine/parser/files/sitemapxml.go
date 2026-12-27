package files

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/utils/errkit"
	urlutil "github.com/projectdiscovery/utils/url"
	"golang.org/x/net/html/charset"
)

// maxSitemapDepth limits how deeply nested sitemap references
// (sitemap index files) are followed.
const maxSitemapDepth = 3

// errOutOfScope is returned when a referenced sitemap is outside the crawl scope.
var errOutOfScope = errors.New("sitemapcrawler: sitemap is out of scope")

// fetchedSitemapsKey carries the sitemaps already fetched for one known files
// run, shared by every visitor of the run. A sitemap index can list itself, or
// sitemaps that list each other, and each reference would otherwise be fetched
// again at every level.
type fetchedSitemapsKey struct{}

// sitemapEntry is what a fetched sitemap gave. The nested references are kept
// so a sitemap first reached at a depth that cut its descendants can be
// expanded again from a shallower one without fetching it twice.
type sitemapEntry struct {
	// depth is the shallowest depth the sitemap was expanded from
	depth    int
	nested   []string
	resp     *http.Response
	reported map[string]struct{}
}

// withFetchedSitemaps adds an empty set to ctx unless it holds one. The
// crawlers fetch sequentially, so the set needs no lock.
func withFetchedSitemaps(ctx context.Context) context.Context {
	if _, ok := ctx.Value(fetchedSitemapsKey{}).(map[string]*sitemapEntry); ok {
		return ctx
	}
	return context.WithValue(ctx, fetchedSitemapsKey{}, map[string]*sitemapEntry{})
}

// sitemapCacheKey drops the fragment, which is not sent to the server, so
// references that differ only by it share one entry. The query is kept.
func sitemapCacheKey(requestURL string) string {
	if i := strings.IndexByte(requestURL, '#'); i >= 0 {
		return requestURL[:i]
	}
	return requestURL
}

// fetchedSitemap returns the entry of requestURL when it was fetched before.
func fetchedSitemap(ctx context.Context, requestURL string) *sitemapEntry {
	fetched, _ := ctx.Value(fetchedSitemapsKey{}).(map[string]*sitemapEntry)
	return fetched[sitemapCacheKey(requestURL)]
}

// markFetched records requestURL as fetched from depth, before the request is
// made so a failed fetch is not repeated either.
func markFetched(ctx context.Context, requestURL string, depth int) *sitemapEntry {
	entry := &sitemapEntry{depth: depth, reported: map[string]struct{}{}}
	if fetched, ok := ctx.Value(fetchedSitemapsKey{}).(map[string]*sitemapEntry); ok {
		fetched[sitemapCacheKey(requestURL)] = entry
	}
	return entry
}

type sitemapXmlCrawler struct {
	httpclient *retryablehttp.Client
	scope      ScopeValidator
	limit      *requestLimit
	hooks      *requestHooks
	cache      *bodyCache
}

// Visit visits the provided URL with file crawlers
func (r *sitemapXmlCrawler) Visit(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	seedSitemap := seedPathSitemapURL(URL)
	URL = originURL(URL)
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
	navigationRequests, err = r.fetchSeedSitemap(ctx, fmt.Sprintf("%s/sitemap.xml", URL), root)
	if seedSitemap == "" {
		return navigationRequests, err
	}
	// a seed with a path also gets the sitemap under that path, such as
	// /app/sitemap.xml, next to the one at the root. One of them being
	// missing is not an error as long as the other one was read.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return navigationRequests, ctxErr
	}
	seedRequests, seedErr := r.fetchSeedSitemap(ctx, seedSitemap, root)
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

// fetchSeedSitemap reads one seed sitemap, reusing the entry of a sitemap that
// was already fetched in this run instead of requesting it again.
func (r *sitemapXmlCrawler) fetchSeedSitemap(ctx context.Context, seed, root string) ([]*navigation.Request, error) {
	if entry := fetchedSitemap(ctx, seed); entry != nil {
		return r.revisit(ctx, entry, root, 0)
	}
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
	if entry := fetchedSitemap(ctx, requestURL); entry != nil {
		return r.revisit(ctx, entry, root, depth)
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
	entry := fetchedSitemap(ctx, requestURL)
	if entry == nil {
		entry = markFetched(ctx, requestURL, depth)
	}

	// the same sitemap serves every seed of an origin, and the cache waits for
	// the crawl's request limits only when it has to fetch. Reading one byte
	// past the cap lets the text parser drop a line the cap cut.
	file, fetchErr := r.cache.fetch(ctx, r.httpclient, r.hooks, r.limit, requestURL, maxSitemapSize+1)
	if fetchErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if file == nil || len(file.body) == 0 {
			return nil, errkit.Wrap(fetchErr, "sitemapcrawler: could not do request")
		}
		// a body read that failed partway still carries the entries read before
		// the cut, which the parser keeps
	}
	// a file the cache already had comes back without an error, so the cancel
	// is checked here as well, before a non-2xx cached answer returns early
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if file == nil || !file.ok() {
		return nil, nil
	}
	resp := file.response()
	var body io.Reader = bytes.NewReader(file.body)
	if fetchErr != nil {
		body = io.MultiReader(body, readError{fetchErr})
	}
	sitemap, err := parseReader(body)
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
	entry.resp = resp
	for _, nested := range sitemap.Sitemap {
		if nestedURL := strings.Trim(nested.Loc, " \t\n"); nestedURL != "" {
			entry.nested = append(entry.nested, nestedURL)
		}
	}
	nestedRequests, err := r.expand(ctx, entry, root, depth)
	return append(navigationRequests, nestedRequests...), err
}

// revisit handles a sitemap that was fetched before. Its own URLs were already
// returned, but when the earlier visit was deeper it may have cut descendants
// that this shallower one can still reach, so the nested references are
// followed again from the cached data, without another request.
func (r *sitemapXmlCrawler) revisit(ctx context.Context, entry *sitemapEntry, root string, depth int) ([]*navigation.Request, error) {
	if depth >= entry.depth {
		return nil, nil
	}
	entry.depth = depth
	return r.expand(ctx, entry, root, depth)
}

// expand follows the nested sitemap references of a fetched sitemap.
func (r *sitemapXmlCrawler) expand(ctx context.Context, entry *sitemapEntry, root string, depth int) (navigationRequests []*navigation.Request, err error) {
	resp := entry.resp
	for _, nestedURL := range entry.nested {
		if err := ctx.Err(); err != nil {
			return navigationRequests, err
		}
		nestedRequests, err := r.crawlReferenced(ctx, nestedURL, root, depth+1)
		if errors.Is(err, errOutOfScope) {
			// return out of scope entries without visiting them so they
			// can still be displayed as out of scope results
			if _, done := entry.reported[nestedURL]; done {
				continue
			}
			entry.reported[nestedURL] = struct{}{}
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
		// read one byte past the cap to tell a body that ends exactly at it
		reader = io.LimitReader(gz, maxSitemapSize+1)
	} else {
		// the same cap as a decompressed file: a sitemap is at most 50MB
		reader = io.LimitReader(buffered, maxSitemapSize+1)
	}
	counter := &byteCounter{r: reader}
	buffered2 := bufio.NewReader(counter)
	// the sitemap protocol also allows a plain text sitemap with one URL per line
	if first, ok := firstNonSpaceByte(buffered2); ok && first != '<' {
		return readTextSitemap(buffered2, counter), nil
	}
	return decodeSitemap(buffered2)
}

// decodeSitemap reads the entries one by one. A sitemap that ends early, as one
// cut at the size cap does, keeps the entries decoded before the cut instead of
// losing all of them; it is an error only when nothing could be decoded.
func decodeSitemap(reader io.Reader) (*sitemapStruct, error) {
	sitemap := &sitemapStruct{}
	decoder := xml.NewDecoder(reader)
	// sitemaps declared as ISO-8859-1, windows-1252 and similar would
	// otherwise fail with "Decoder.CharsetReader is nil"
	decoder.CharsetReader = charset.NewReaderLabel
	depth := 0
	for {
		token, err := decoder.Token()
		if err != nil {
			if err == io.EOF && depth == 0 {
				return sitemap, nil
			}
			if len(sitemap.URLs)+len(sitemap.Sitemap) > 0 {
				return sitemap, nil
			}
			return nil, errkit.Wrap(err, "sitemapcrawler: could not decode xml")
		}
		switch element := token.(type) {
		case xml.StartElement:
			depth++
			// entries are the direct children of the root element
			if depth != 2 || (element.Name.Local != "url" && element.Name.Local != "sitemap") {
				continue
			}
			var entry parsedURL
			if err := decoder.DecodeElement(&entry, &element); err != nil {
				if len(sitemap.URLs)+len(sitemap.Sitemap) > 0 {
					return sitemap, nil
				}
				return nil, errkit.Wrap(err, "sitemapcrawler: could not decode xml")
			}
			depth--
			if element.Name.Local == "url" {
				sitemap.URLs = append(sitemap.URLs, entry)
			} else {
				sitemap.Sitemap = append(sitemap.Sitemap, entry)
			}
		case xml.EndElement:
			depth--
		}
	}
}

// firstNonSpaceByte peeks the first byte that is not whitespace or part of a
// UTF-8 byte order mark, without consuming anything.
func firstNonSpaceByte(r *bufio.Reader) (byte, bool) {
	skip := 0
	if head, _ := r.Peek(3); len(head) == 3 && head[0] == 0xef && head[1] == 0xbb && head[2] == 0xbf {
		skip = 3
	}
	for n := skip + 1; n <= 4096; n++ {
		buf, _ := r.Peek(n)
		if len(buf) < n {
			return 0, false
		}
		switch b := buf[n-1]; b {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			return b, true
		}
	}
	return 0, false
}

// byteCounter counts the bytes read through it.
type byteCounter struct {
	r io.Reader
	n int64
}

func (c *byteCounter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// maxSitemapLine is the longest text sitemap line that is read. A longer line
// is not a URL worth keeping and is skipped, without losing the other lines.
const maxSitemapLine = 1 << 20

// readTextSitemap reads a plain text sitemap, one URL per line. Like an XML
// sitemap cut at the size cap, it keeps the URLs read before an overlong line,
// and it drops a last line that the cap cut off, which is only part of a URL.
func readTextSitemap(reader *bufio.Reader, counter *byteCounter) *sitemapStruct {
	sitemap := &sitemapStruct{}
	first := true
	for {
		line, tooLong, terminated, err := readLimitedLine(reader, maxSitemapLine)
		if len(line) > 0 || tooLong || terminated {
			// an unterminated last line is complete only at a genuine EOF
			cut := !terminated && (!errors.Is(err, io.EOF) || counter.n > maxSitemapSize)
			if !tooLong && !cut {
				text := strings.TrimSpace(string(line))
				if first {
					text = strings.TrimSpace(strings.TrimPrefix(text, "\ufeff"))
				}
				if hasHTTPScheme(text) {
					sitemap.URLs = append(sitemap.URLs, parsedURL{Loc: text})
				}
			}
			first = false
		}
		if err != nil {
			return sitemap
		}
	}
}

// hasHTTPScheme reports whether s starts with http:// or https:// in any case.
func hasHTTPScheme(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

// readLimitedLine reads one line without its newline, keeping at most limit
// bytes. The rest of a longer line is read and dropped, and tooLong is set.
func readLimitedLine(r *bufio.Reader, limit int) (line []byte, tooLong, terminated bool, err error) {
	for {
		chunk, rerr := r.ReadSlice('\n')
		if !tooLong {
			line = append(line, chunk...)
			if len(line) > limit {
				tooLong = true
				line = nil
			}
		}
		switch {
		case rerr == nil:
			if !tooLong {
				line = bytes.TrimRight(line, "\r\n")
			}
			return line, tooLong, true, nil
		case errors.Is(rerr, bufio.ErrBufferFull):
			continue
		default:
			return line, tooLong, false, rerr
		}
	}
}

// readError is a Reader that fails with err, so the parser sees the read
// failure that ended a cached body.
type readError struct {
	err error
}

func (r readError) Read([]byte) (int, error) {
	return 0, r.err
}

// completeEntries cuts a body that stopped in the middle of an entry back to the
// last whole one, so the entries before a broken read are still parsed and the
// half-written last one is not read as a URL.
func completeEntries(body []byte) []byte {
	end := -1
	for _, tag := range [][]byte{[]byte("</url>"), []byte("</sitemap>")} {
		if i := bytes.LastIndex(body, tag); i >= 0 {
			if stop := i + len(tag); stop > end {
				end = stop
			}
		}
	}
	if end <= 0 {
		return nil
	}
	return body[:end]
}
