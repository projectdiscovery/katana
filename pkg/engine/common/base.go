package common

import (
	"context"
	"errors"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/PuerkitoBio/goquery"
	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/engine/common/classify"
	"github.com/projectdiscovery/katana/pkg/engine/parser/files"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/katana/pkg/utils/filters"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/utils/errkit"
	httputil "github.com/projectdiscovery/utils/http"
	mapsutil "github.com/projectdiscovery/utils/maps"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/remeh/sizedwaitgroup"
)

// Shared represents the shared state and configuration used across all crawl sessions.
// It maintains common resources like HTTP headers, cookie jars, known files database,
// and crawler options that are reused for efficiency across multiple crawl operations.
const (
	backoffBase = 1 * time.Second
	backoffMax  = 30 * time.Second
)

type hostBackoff struct {
	consecutive atomic.Int32
	// notBefore is the time the host asked the crawl to wait until, from the
	// Retry-After of a throttle, as unix nanoseconds. Zero means it asked for
	// nothing beyond the crawl's own backoff.
	notBefore atomic.Int64
}

const hostBackoffsCacheSize = 10000

type Shared struct {
	Headers           map[string]string
	HostHeaders       utils.HostHeaders
	KnownFiles        *files.KnownFiles
	Options           *types.CrawlerOptions
	Jar               *httputil.CookieJar
	PathTrie          *utils.PathTrie
	DomainPageCounter sync.Map
	hostBackoffs      *lru.Cache[string, *hostBackoff]
	hostRateLimitInit sync.Map
	blockWarned       sync.Map
	// pageClassifier decides whether a response is a page to parse or an error
	// document, and pageWarned holds the hosts it has already reported.
	pageClassifier *classify.Classifier
	pageWarned     *sync.Map
	// knownFilesClient is the http client used for robots.txt and sitemap.xml
	knownFilesClient *retryablehttp.Client
	// checkpoint records the crawl sessions for resuming, nil unless the
	// engine enabled it
	checkpoint *checkpointer
}

// NewShared creates a new Shared instance with the provided crawler options.
// It initializes the HTTP headers, known files database (if configured), and an empty cookie jar.
// Returns an error if the HTTP client or cookie jar creation fails.
func NewShared(options *types.CrawlerOptions) (*Shared, error) {
	backoffCache, err := lru.New[string, *hostBackoff](hostBackoffsCacheSize)
	if err != nil {
		return nil, errkit.Wrap(err, "could not create backoff cache")
	}
	hostHeaders, err := utils.ParseHostHeaders(options.Options.HostHeaders)
	if err != nil {
		return nil, err
	}
	shared := &Shared{
		Headers:      options.Options.ParseCustomHeaders(),
		HostHeaders:  hostHeaders,
		Options:      options,
		hostBackoffs: backoffCache,
	}
	if options.Options.PageClassify {
		shared.pageClassifier = classify.New(classify.Options{})
		shared.pageWarned = newPageWarningMap()
	}
	// create an empty cookie jar, this is used to store cookies during the crawl
	jar, err := httputil.NewCookieJar()
	if err != nil {
		return nil, errkit.Wrap(err, "could not create cookie jar")
	}
	shared.Jar = jar

	if options.Options.KnownFiles != "" {
		httpclient, _, err := BuildHttpClient(options.Dialer, options.Options, nil, nil)
		if err != nil {
			return nil, errkit.Wrap(err, "could not create http client")
		}
		shared.knownFilesClient = httpclient
		// a known file is a request to the target like any other: it carries the
		// crawl's headers and cookies, so a site that serves robots.txt or
		// sitemap.xml only to a signed-in client still gives them to the crawl
		applyCookieJar(httpclient, jar)
		shared.KnownFiles = files.New(httpclient, options.Options.KnownFiles, func(u *url.URL, rootHostname string) bool {
			// a known file is a request like any other: a host the user excluded
			// is not asked for its robots.txt, its sitemaps or its folders, and a
			// sitemap index naming one does not reach it either
			if !ValidateNetworkPolicy(options.NetworkPolicy, u.String()) {
				return false
			}
			validated, err := options.ValidateScope(u.String(), rootHostname)
			return err == nil && validated
		})
		shared.KnownFiles.SetMaxBodySize(options.Options.BodyReadSize)
		shared.KnownFiles.SetRequestLimiter(shared.waitKnownFilesSlot)
		shared.KnownFiles.SetRequestDecorator(func(req *retryablehttp.Request) {
			for name, value := range shared.Headers {
				// a known file is read as text: with Accept-Encoding set here,
				// net/http would stop decoding the body and the cache would
				// keep compressed bytes
				if strings.EqualFold(name, "Accept-Encoding") {
					continue
				}
				req.Header.Set(name, value)
				if strings.EqualFold(name, "Host") {
					req.Host = value
				}
			}
		})
		// a response from a known file is a response from the host like any
		// other: a throttle paces the request after it, and a success only
		// lowers the host's backoff count, while the wait the host asked for
		// runs out by itself
		shared.KnownFiles.SetResponseObserver(shared.observeKnownFileResponse)
	}

	if options.Options.FilterSimilar {
		shared.PathTrie = utils.NewPathTrie(options.Options.FilterSimilarThreshold)
	}

	return shared, nil
}

// Enqueue adds one or more navigation requests to the crawl queue after applying
// validation checks. The method performs the following checks in order:
//  1. URL format validation
//  2. Query parameter handling (if IgnoreQueryParams is enabled)
//  3. Depth filtering - skips URLs exceeding MaxDepth before uniqueness check
//     to prevent caching URLs that would be rejected, allowing them to be
//     processed if discovered later at valid depths via different paths
//  4. Scope validation - ensures URLs belong to the allowed crawl scope
//  5. Uniqueness filtering - prevents duplicate URL crawling; consumed only
//     for accepted visits, so a rejected discovery never marks a URL seen
//  6. Cycle detection - identifies URLs stuck in redirect loops
//
// For in-scope URLs, the method also handles path climbing when enabled,
// extracting and enqueuing parent directory paths.
// Out-of-scope URLs are sent to output if DisplayOutScope is enabled.
func (s *Shared) Enqueue(queue *queue.Queue, navigationRequests ...*navigation.Request) {
	if s.checkpoint != nil {
		// a checkpoint is not taken between a URL being marked seen and its
		// request being queued
		s.checkpoint.capture.RLock()
		defer s.checkpoint.capture.RUnlock()
	}
	for _, nr := range navigationRequests {
		if nr.URL == "" || !utils.IsURL(nr.URL) {
			if s.Options.Options.OnSkipURL != nil {
				s.Options.Options.OnSkipURL(nr.URL)
			}
			continue
		}

		// A host the -exclude policy denies is never requested, wherever it was
		// discovered. The seed targets are checked in the runner; this is the
		// gate for every link, redirect and form action the crawl uncovers.
		if !ValidateNetworkPolicy(s.Options.NetworkPolicy, nr.URL) {
			if s.Options.Options.OnSkipURL != nil {
				s.Options.Options.OnSkipURL(nr.URL)
			}
			continue
		}

		reqUrl := s.uniqueKey(nr)

		if (s.Options.Options.AuthCredentials != "" || s.Options.Options.RecordedFlow != "") && isLogoutURL(nr.URL) {
			continue
		}

		// When maximum depth is exceeded, output discovered URLs without enqueuing
		// them for visiting. Uniqueness is intentionally not consumed on the raw URL
		// here (namespaced keys are stored in the disk-backed unique filter instead)
		// so that URLs can still be visited if later discovered at a valid depth.
		if nr.Depth > s.Options.Options.MaxDepth {
			// A custom-fields carrier exists only to deliver the fields the
			// parser extracted from a fetched page, at that page's own URL and
			// the child depth. It is never queued, so the visit of that URL
			// must not swallow it; it dedupes on its own key so repeated
			// discoveries of the same fields still report once.
			if len(nr.CustomFields) > 0 {
				if s.Options.UniqueFilter.UniqueURL("fields\x00" + depthIdentity(nr, reqUrl)) {
					s.Output(nr, nil, ErrMaxDepthReached)
				}
				continue
			}
			// a URL already accepted for a visit gets its real result, so it
			// needs no beyond-depth line; the unique filter is consumed only
			// on acceptance, making it the one dedupe path for visited URLs
			if reqUrl != "" && s.Options.UniqueFilter.HasURL(reqUrl) {
				continue
			}
			// out of scope URLs are not reported, unless asked for
			if !s.ValidateScope(nr.URL, nr.RootHostname) {
				if s.Options.Options.DisplayOutScope {
					if s.Options.UniqueFilter.UniqueURL("oos\x00" + depthIdentity(nr, reqUrl)) {
						s.Output(nr, nil, ErrOutOfScope)
					}
				}
				continue
			}
			// a request a resumed seed still has to make gets its real
			// result when that seed runs, so it needs no beyond-depth line
			if s.isPending(nr) {
				continue
			}
			if !s.Options.UniqueFilter.UniqueURL("depth\x00" + depthIdentity(nr, reqUrl)) {
				continue
			}
			s.Output(nr, nil, ErrMaxDepthReached)
			continue
		}

		if s.Options.Options.MaxDomainPages > 0 {
			if domain := nr.RootHostname; domain != "" {
				counter := s.DomainCounter(domain)
				if counter.Load() >= int64(s.Options.Options.MaxDomainPages) {
					continue
				}
			}
		}

		// skip crawling if the endpoint is not in scope
		inScope := s.ValidateScope(nr.URL, nr.RootHostname)
		if !inScope {
			// if the user requested anyway out of scope items
			// they are sent to output without visiting, once even when the
			// URL is also linked beyond the max depth. The rejection does not
			// consume the raw URL in the unique filter: a URL out of scope for
			// one target can still be in scope for another.
			if s.Options.Options.DisplayOutScope {
				if s.Options.UniqueFilter.UniqueURL("oos\x00" + depthIdentity(nr, reqUrl)) {
					s.Output(nr, nil, ErrOutOfScope)
				}
			}
			continue
		}

		// A request a resumed seed still has to make is already queued
		// there: a rediscovery must not queue it again, whatever key the
		// similarity fingerprint computes for it now. This runs after the
		// scope branch so an out-of-scope rediscovery is still reported
		// with -display-out-scope. A custom-fields carrier still goes
		// through, as it does for a seen URL, so the fields it carries
		// are reported.
		if len(nr.CustomFields) == 0 && s.isPending(nr) {
			continue
		}

		// Ignore blank URL items and only work on unique items
		if !s.Options.UniqueFilter.UniqueURL(reqUrl) && len(nr.CustomFields) == 0 {
			continue
		}
		s.markVisited(queue, reqUrl)
		// - URLs stuck in a loop
		// a url past Chrome's own limit is a cycle
		if len(nr.URL) > filters.MaxChromeURLLength {
			continue
		}
		// the check is linear in the url and keeps a bounded table, so every
		// url is checked whatever its length. The body is not part of it, a
		// long form body says nothing about a crawl loop, so a request with a
		// long body still has its url checked.
		if s.Options.UniqueFilter.IsCycle(nr.URL) {
			continue
		}

		queue.Push(nr, s.priority(nr))

		s.enqueueParents(queue, nr)
	}
}

// uniqueKey is the key a request is deduplicated by, after the query,
// similarity, and method scoping rules are applied.
func (s *Shared) uniqueKey(nr *navigation.Request) string {
	return s.dedupeKey(nr, true)
}

// stableKey is the dedupe key without the similarity fingerprint. The
// fingerprint of a URL changes as the path trie promotes segments, so it
// cannot identify a request across the whole run; the stable key can.
func (s *Shared) stableKey(nr *navigation.Request) string {
	return s.dedupeKey(nr, false)
}

func (s *Shared) dedupeKey(nr *navigation.Request, similar bool) string {
	if nr.RequestURL() == "" || s.Options == nil {
		return ""
	}
	// Normalize only the URL so query stripping and similarity fingerprinting
	// never treat a non-GET request body as part of the URL.
	reqUrl := nr.URL
	if s.Options.Options.IgnoreQueryParams {
		reqUrl = utils.ReplaceAllQueryParam(reqUrl, "")
	}
	if similar && s.Options.Options.FilterSimilar {
		reqUrl = utils.FingerprintURL(reqUrl, s.PathTrie)
	}
	if nr.Method != http.MethodGet {
		reqUrl += ":" + nr.Body
	}
	return nr.RequestKeyFor(reqUrl)
}

// enqueueParents queues the parent paths of nr when path climbing is on.
func (s *Shared) enqueueParents(queue *queue.Queue, nr *navigation.Request) {
	if !s.Options.Options.PathClimb {
		return
	}
	for _, extractedParentURL := range utils.ExtractParentPaths(nr.URL) {
		if !utils.IsURL(extractedParentURL) {
			continue
		}

		// a parent a resumed seed still has pending is fetched there
		if s.isPending(&navigation.Request{Method: http.MethodGet, URL: extractedParentURL}) {
			continue
		}

		checkURL := extractedParentURL
		if s.Options.Options.FilterSimilar {
			checkURL = utils.FingerprintURL(checkURL, s.PathTrie)
		}
		if !s.Options.UniqueFilter.UniqueURL(checkURL) {
			continue
		}
		s.markVisited(queue, checkURL)
		if !s.ValidateScope(extractedParentURL, nr.RootHostname) {
			continue
		}

		parentDepth := nr.Depth
		if parentDepth > 0 {
			parentDepth--
		}

		// a parent directory is fetched with GET: the method of the request that
		// led to it may be a POST whose body it lacks
		parentReq := &navigation.Request{
			Method:       http.MethodGet,
			URL:          extractedParentURL,
			Depth:        parentDepth,
			RootHostname: nr.RootHostname,
			Source:       nr.Source,
			Tag:          "path-climb",
		}
		queue.Push(parentReq, s.priority(parentReq))
	}
}

// ValidateScope checks whether a given URL is within the allowed crawling scope
// based on the configured scope rules and the root hostname.
// Returns true if the URL passes scope validation, false otherwise.
// ValidateNetworkPolicy checks the host (with port, if present) of rawURL
// against np so -exclude matches hosts rather than URL paths.
func ValidateNetworkPolicy(np *networkpolicy.NetworkPolicy, rawURL string) bool {
	if np == nil {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return np.Validate(rawURL)
	}
	if !np.Validate(u.Host) {
		return false
	}
	// networkpolicy.Validate short-circuits bare IP literals via its CIDR
	// ranger without checking regex DenyRules; check DenyRules directly so
	// regex exclusions also apply to IP-literal hosts without ports.
	hostname := u.Hostname()
	for _, rx := range np.DenyRules {
		if rx.MatchString(u.Host) || (hostname != u.Host && rx.MatchString(hostname)) {
			return false
		}
	}
	// a rule can name the port the url leaves out, and the request goes to that
	// port: the host is asked about with the scheme's default port too
	if u.Port() == "" {
		if port := defaultPort(u.Scheme); port != "" {
			withPort := net.JoinHostPort(hostname, port)
			if !np.Validate(withPort) {
				return false
			}
			for _, rx := range np.DenyRules {
				if rx.MatchString(withPort) {
					return false
				}
			}
		}
	}
	return true
}

func (s *Shared) ValidateScope(URL string, root string) bool {
	parsed, err := urlutil.Parse(URL)
	if err != nil {
		gologger.Warning().Msgf("failed to parse url while validating scope: %v", err)
		return false
	}
	scopeValidated, err := s.Options.ScopeManager.Validate(parsed.URL, root)
	return err == nil && scopeValidated
}

// defaultPort returns the port a scheme uses when the url writes none.
func defaultPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	case "ftp":
		return "21"
	}
	return ""
}

// Output writes a crawl result to the configured output writer.
// It creates a Result object containing the navigation request, response (if any),
// and error information (if any), then writes it to the output writer.
// If an OnResult callback is configured and output writing succeeds, the callback is invoked.
func (s *Shared) Output(navigationRequest *navigation.Request, navigationResponse *navigation.Response, err error) {
	s.output(navigationRequest, navigationResponse, err, false)
}

// OutputBrowserResponse writes a result a browser engine produced. The standard
// engine reads at most -mrs bytes off the wire, so its response already carries
// the limit and Output leaves it alone. A browser hands the body over whole, so
// this path applies the same limit before writing, to the body only.
func (s *Shared) OutputBrowserResponse(navigationRequest *navigation.Request, navigationResponse *navigation.Response, err error) {
	s.output(navigationRequest, navigationResponse, err, true)
}

func (s *Shared) output(navigationRequest *navigation.Request, navigationResponse *navigation.Response, err error, capBody bool) {
	var errData string
	if err != nil {
		errData = err.Error()
	}
	// Write the found result to output
	result := &output.Result{
		Timestamp: time.Now(),
		Request:   navigationRequest,
		Response:  navigationResponse,
		Error:     errData,
	}

	if capBody {
		CapResponseBody(result, s.Options.Options.BodyReadSize)
	}

	outputErr := s.Options.OutputWriter.Write(result)

	if s.Options.Options.OnResult != nil && outputErr == nil {
		s.Options.Options.OnResult(*result)
	}
}

// CapResponseBody cuts a response body to the -mrs limit. The standard engine
// reads at most BodyReadSize bytes off the wire, while the browser engines are
// handed the body whole, so the limit has to be applied to what they write. A
// limit of zero means an empty body, exactly what the standard engine's
// LimitReader does with zero.
//
// The raw dump carries the headers plus the body, so only its body part is cut:
// cutting the whole dump to the limit would eat into the body by the size of the
// headers and leave the dump with fewer body bytes than the body field. The
// result is copied rather than edited in place, because the caller keeps parsing
// the response after writing it, and the caller's response is left untouched
// when nothing has to be cut.
func CapResponseBody(result *output.Result, maxBodySize int) {
	if result == nil || result.Response == nil || maxBodySize < 0 {
		return
	}
	response := *result.Response
	// A body in another charset is cut at the limit as it is, unless its own
	// bytes are UTF-8 with a torn tail: its last byte is a whole character
	// there, and backing off would drop it.
	contentType := ""
	if response.Resp != nil {
		contentType = response.Resp.Header.Get("Content-Type")
		// Hybrid keeps header names as the browser reports them, which is
		// lower case over HTTP/2, so Get can miss a lower-case content-type.
		if contentType == "" {
			for name, values := range response.Resp.Header {
				if strings.EqualFold(name, "Content-Type") && len(values) > 0 {
					contentType = values[0]
					break
				}
			}
		}
	}
	changed := false
	if len(response.Body) > maxBodySize {
		if response.BodyIsUTF8 {
			// The serialized DOM is UTF-8 whatever the headers declare.
			response.Body = utils.TrimToRuneBoundary(response.Body, maxBodySize)
		} else {
			response.Body = utils.TrimCappedBodyToLimit(response.Body, maxBodySize, contentType)
		}
		changed = true
	}
	if raw, cut := capRawBody(response.Raw, maxBodySize, contentType); cut {
		response.Raw = raw
		changed = true
	}
	if !changed {
		return
	}
	result.Response = &response
}

// capRawBody cuts the body part of a raw HTTP response dump to maxBodySize,
// leaving the status line and headers whole.
func capRawBody(raw string, maxBodySize int, contentType string) (string, bool) {
	if raw == "" {
		return raw, false
	}
	bodyStart := 0
	if sep := strings.Index(raw, "\r\n\r\n"); sep >= 0 {
		bodyStart = sep + 4
	} else if sep := strings.Index(raw, "\n\n"); sep >= 0 {
		bodyStart = sep + 2
	}
	if len(raw)-bodyStart <= maxBodySize {
		return raw, false
	}
	return raw[:bodyStart] + utils.TrimCappedBodyToLimit(raw[bodyStart:], maxBodySize, contentType), true
}

// logoutURLPattern matches the words of a logout endpoint. The spaced, dashed
// and underscored forms must start a word, so "blog-out-of-office" and
// "catalog_outlet" do not match. The ambiguous terms must be a whole path
// segment or parameter value, so "disconnected-states", "terminate-contract"
// and "ukraine-sairam" are kept, while "/disconnect" and "?action=sair" are caught.
var logoutURLPattern = regexp.MustCompile(`(?i)(?:(?:^|[^a-z0-9])(?:log[\s_-]?out|sign[\s_-]?out|signout|deconnexion|cerrar[\s_-]?sesion|abmelden|uitloggen|ausloggen|end[\s_-]?session|desconectar|afmelden|wyloguj|sign[\s_-]?off)` +
	`|` +
	`(?:^|[/?&=])(?:sair|disconnect|terminate|salir)(?:$|[/?&#.]))`)

// logoutValuePattern matches a parameter value that is a logout word on its
// own, such as action=logout.
var logoutValuePattern = regexp.MustCompile(`(?i)^(?:log[\s_-]?out|sign[\s_-]?out|sign[\s_-]?off|deconnexion|cerrar[\s_-]?sesion|abmelden|uitloggen|ausloggen|end[\s_-]?session|desconectar|afmelden|wyloguj|sair|disconnect|terminate|salir)$`)

var (
	compactLogoutPattern = regexp.MustCompile(`(?i)logout|signout`)
	singleTokenPattern   = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
)

// logoutWordPrefixes are the beginnings of ordinary words that end in "log",
// so "dialogout" is the word dialog and not a logout.
var logoutWordPrefixes = []string{"dia", "cata", "ana", "mono", "epi", "travel"}

// contentSections are the first-level path segments of pages about a topic.
// A logout word below one of them names an article, such as
// /blog/logout-best-practices, and not an endpoint.
var contentSections = map[string]struct{}{
	"blog": {}, "blogs": {}, "docs": {}, "documentation": {}, "articles": {},
	"article": {}, "news": {}, "posts": {}, "guides": {}, "tutorials": {},
	"wiki": {}, "learn": {},
}

func isAlnumByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// hasCompactLogout reports whether s holds the compact logout or signout word
// inside an identifier, such as doLogout, userlogout.php or memberSignOut.do.
func hasCompactLogout(s string) bool {
	for _, loc := range compactLogoutPattern.FindAllStringIndex(s, -1) {
		if loc[0] == 0 || !isAlnumByte(s[loc[0]-1]) {
			return true
		}
		prev, first := s[loc[0]-1], s[loc[0]]
		// camel case: the word starts with a capital after a lower case letter
		if prev >= 'a' && prev <= 'z' && first >= 'A' && first <= 'Z' {
			return true
		}
		if !strings.EqualFold(s[loc[0]:loc[1]], "logout") {
			return true
		}
		prefix := strings.ToLower(s[:loc[0]])
		ordinary := false
		for _, p := range logoutWordPrefixes {
			if strings.HasSuffix(prefix, p) {
				ordinary = true
				break
			}
		}
		if !ordinary {
			return true
		}
	}
	return false
}

func isLogoutSegment(segment string) bool {
	return hasCompactLogout(segment) || logoutURLPattern.MatchString(segment)
}

func isLogoutPath(path string) bool {
	for i, segment := range strings.Split(strings.Trim(path, "/"), "/") {
		if i == 0 {
			if _, ok := contentSections[strings.ToLower(segment)]; ok {
				return false
			}
		}
		if isLogoutSegment(segment) {
			return true
		}
	}
	return false
}

func isLogoutQuery(rawQuery string) bool {
	unescape := func(v string) string {
		if u, err := url.QueryUnescape(v); err == nil {
			return u
		}
		return v
	}
	for _, pair := range strings.Split(rawQuery, "&") {
		name, value, hasValue := strings.Cut(pair, "=")
		if isLogoutSegment(unescape(name)) {
			return true
		}
		if !hasValue {
			continue
		}
		// a value counts when it is a logout word or an identifier such as
		// do_logout, and not when it only mentions the word, as in
		// ref=logout-banner
		value = unescape(value)
		if logoutValuePattern.MatchString(value) || (singleTokenPattern.MatchString(value) && hasCompactLogout(value)) {
			return true
		}
	}
	return false
}

// isLogoutURL reports whether the path or query of rawURL names a logout
// endpoint. The host is not checked, since a name such as logout.example.com
// says nothing about the page being requested. Pages that only mention the
// word, such as /blog/logout-best-practices or ?ref=logout-banner, are kept.
func isLogoutURL(rawURL string) bool {
	path, query, _ := strings.Cut(rawURL, "?")
	if u, err := url.Parse(rawURL); err == nil {
		// u.Path is already decoded: decoding it again would turn a literal
		// "%2F" or "%25" of the path into something it never was
		path, query = u.Path, u.RawQuery
	}
	return isLogoutPath(path) || isLogoutQuery(query)
}

func (s *Shared) DomainCounter(domain string) *atomic.Int64 {
	val, _ := s.DomainPageCounter.LoadOrStore(domain, &atomic.Int64{})
	return val.(*atomic.Int64)
}

// ReservePage takes one page from the domain's -mdp budget and reports whether
// that page may be fetched. The check and the charge are one atomic step, so
// two workers cannot both take the last page, and a page that is not fetched is
// never charged.
func (s *Shared) ReservePage(domain string) bool {
	max := s.Options.Options.MaxDomainPages
	if max <= 0 {
		return true
	}
	counter := s.DomainCounter(domain)
	for {
		spent := counter.Load()
		if spent >= int64(max) {
			return false
		}
		if counter.CompareAndSwap(spent, spent+1) {
			return true
		}
	}
}

// RequestHost returns the normalized lowercase hostname for rawURL, falling
// back to fallback when rawURL is empty or has no hostname.
func RequestHost(rawURL, fallback string) string {
	if rawURL != "" {
		if parsed, err := url.Parse(rawURL); err == nil {
			if host := strings.ToLower(parsed.Hostname()); host != "" {
				return host
			}
		}
	}
	return strings.ToLower(fallback)
}

// ResponseHost returns the normalized lowercase hostname that sent resp (after
// any redirects), falling back to fallback when unavailable.
func ResponseHost(resp *navigation.Response, fallback string) string {
	if resp != nil {
		if host := strings.ToLower(RespondingHost(resp.Resp, "")); host != "" {
			return host
		}
	}
	return strings.ToLower(fallback)
}

type hostRateLimitKey struct {
	limiter *ratelimit.AutoLimiter
	host    string
}

// TakeRateLimits waits for the global rate limits and the per-host rate limit
// of host, for each one that is set.
func (s *Shared) TakeRateLimits(host string) {
	if s.Options == nil {
		return
	}
	if s.Options.RateLimit != nil {
		s.Options.RateLimit.Take()
	}
	if s.Options.RateLimitMinute != nil {
		s.Options.RateLimitMinute.Take()
	}
	s.TakeHostRateLimit(host)
}

// TakeHostRateLimit takes one token for host, serializing initial bucket
// creation so concurrent first requests to an unregistered host share one
// AutoLimiter bucket.
func (s *Shared) TakeHostRateLimit(host string) {
	if s.Options == nil || s.Options.HostRateLimit == nil {
		return
	}
	host = strings.ToLower(host)
	limiter := s.Options.HostRateLimit
	key := hostRateLimitKey{limiter: limiter, host: host}
	val, _ := s.hostRateLimitInit.LoadOrStore(key, &sync.Once{})
	took := false
	val.(*sync.Once).Do(func() {
		_ = limiter.Take(host)
		took = true
	})
	if !took {
		_ = limiter.Take(host)
	}
}

func (s *Shared) backoffFor(host string) *hostBackoff {
	host = strings.ToLower(host)
	if val, ok := s.hostBackoffs.Get(host); ok {
		return val
	}
	b := &hostBackoff{}
	if existing, ok, _ := s.hostBackoffs.PeekOrAdd(host, b); ok {
		return existing
	}
	return b
}

// ApplyBackoff sleeps if the host has accumulated throttle signals.
func (s *Shared) ApplyBackoff(host string) {
	_ = s.ApplyBackoffContext(context.Background(), host)
}

// ApplyBackoffContext is ApplyBackoff with a wait that ends early, returning
// the context error, when ctx is done.
func (s *Shared) ApplyBackoffContext(ctx context.Context, host string) error {
	b := s.backoffFor(host)
	n := b.consecutive.Load()
	delay := time.Duration(0)
	if n > 0 {
		delay = time.Duration(math.Min(
			float64(backoffBase)*math.Pow(2, float64(n-1)),
			float64(backoffMax),
		))
		jitter := time.Duration(rand.Int64N(int64(delay) / 2))
		delay += jitter
	}
	// the host may have asked for a longer wait than the backoff would take
	if until := b.notBefore.Load(); until > 0 {
		if wait := time.Until(time.Unix(0, until)); wait > delay {
			delay = wait
		}
	}
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
		// a second throttle may have pushed the host's deadline out while this
		// one was waiting, so the deadline is read again rather than trusted as
		// it was before the wait
		until := b.notBefore.Load()
		if until == 0 {
			return nil
		}
		remaining := time.Until(time.Unix(0, until))
		if remaining <= 0 {
			return nil
		}
		timer.Reset(remaining)
	}
}

// RecordThrottle increments backoff state for a throttled host. A Retry-After
// the server sent is kept too: it is the wait the server asked for, which the
// crawl's own backoff can only guess at. A wait past retryAfterCap is capped,
// because a host asking for an hour is asking the crawl to stop rather than to
// pace itself.
func (s *Shared) RecordThrottle(host string, statusCode int, retryAfter time.Duration) {
	b := s.backoffFor(host)
	b.consecutive.Add(1)
	if retryAfter > 0 {
		if retryAfter > retryAfterCap {
			retryAfter = retryAfterCap
		}
		until := time.Now().Add(retryAfter).UnixNano()
		for {
			current := b.notBefore.Load()
			if until <= current {
				break
			}
			if b.notBefore.CompareAndSwap(current, until) {
				break
			}
		}
	}
	gologger.Debug().Msgf("Host %s returned %d, backing off", host, statusCode)
}

// observeKnownFileResponse reports a known-file response to the host's pacing:
// a throttle records the wait it asked for, and any other response only lowers
// the host's backoff count, while the wait the host asked for runs out by
// itself.
func (s *Shared) observeKnownFileResponse(resp *http.Response) {
	if resp == nil {
		return
	}
	host := strings.ToLower(RespondingHost(resp, ""))
	if IsThrottled(resp.StatusCode) {
		s.RecordThrottle(host, resp.StatusCode, RetryAfterWait(resp.Header))
		return
	}
	s.RecordSuccess(host)
}

// RecordSuccess decrements backoff state on a successful response. A wait the
// host asked for is kept until it runs out: a success that arrives inside it
// came from a request sent before or alongside the throttle, and says nothing
// about whether the host is ready for the next one.
func (s *Shared) RecordSuccess(host string) {
	b := s.backoffFor(host)
	if b.consecutive.Load() > 0 {
		b.consecutive.Add(-1)
	}
}

// IsThrottled returns true if the status code indicates rate limiting.
func IsThrottled(statusCode int) bool {
	return statusCode == http.StatusTooManyRequests || statusCode == http.StatusServiceUnavailable
}

// CrawlSession represents an active crawling session for a specific target URL.
// It maintains the session context, cancellation function, parsed URL information,
// the request queue, and HTTP/browser clients needed for the crawl operation.
type CrawlSession struct {
	Ctx        context.Context
	CancelFunc context.CancelFunc
	URL        *url.URL
	Hostname   string
	Queue      *queue.Queue
	HttpClient *retryablehttp.Client
	Browser    *rod.Browser

	// surface stops the crawl when new pages stop adding surface, nil when
	// -stale-pages is not set
	surface *surfaceTracker

	// redirects holds the targets of redirects the http client followed, by
	// URL, until the response it ended up with is reported for them
	redirects sync.Map
}

// Clone returns the session one visit runs with. It shares the crawl's
// context, queue, http client and surface tracker, and starts with its own
// browser and its own redirect bookkeeping. The session is never copied by
// value: it holds a sync.Map, which must not be copied after first use.
func (s *CrawlSession) Clone() *CrawlSession {
	return &CrawlSession{
		Ctx:        s.Ctx,
		CancelFunc: s.CancelFunc,
		URL:        s.URL,
		Hostname:   s.Hostname,
		Queue:      s.Queue,
		HttpClient: s.HttpClient,
		Browser:    s.Browser,
		surface:    s.surface,
	}
}

// inScopeSurface keeps the requests the crawl would follow: links it would not
// follow, such as out of scope links and the logout links of an authenticated
// crawl, are not surface of the target.
func (s *Shared) inScopeSurface(nr *navigation.Request) bool {
	if (s.Options.Options.AuthCredentials != "" || s.Options.Options.RecordedFlow != "") && isLogoutURL(nr.URL) {
		return false
	}
	return s.ValidateScope(nr.URL, nr.RootHostname)
}

// ObservePage records a parsed page and the requests found on it. When the
// last -stale-pages pages added no new path, parameter or form, it stops the
// crawl and reports true.
func (s *Shared) ObservePage(crawlSession *CrawlSession, found []*navigation.Request) bool {
	if crawlSession == nil || crawlSession.surface == nil {
		return false
	}
	exhausted := crawlSession.surface.Observe(found, s.inScopeSurface)
	// A crawl that a deadline or the caller already ended must report that, not
	// a stale stop.
	if exhausted && crawlSession.Ctx.Err() == nil && crawlSession.surface.stalled.CompareAndSwap(false, true) {
		gologger.Info().Msgf("Stopping the crawl of %s: the last %d pages added no new paths, parameters or forms", crawlSession.URL, s.Options.Options.StalePages)
		crawlSession.CancelFunc()
	}
	return exhausted
}

// ObserveDiscoveries records requests found while a page was visited, such as
// those of its subresources. They count as growth of the page being visited,
// not as a page of their own.
func (s *Shared) ObserveDiscoveries(crawlSession *CrawlSession, found []*navigation.Request) {
	if crawlSession == nil || crawlSession.surface == nil {
		return
	}
	crawlSession.surface.Add(found, s.inScopeSurface)
}

// Err returns the error that ended the crawl session. A crawl stopped because
// it stopped finding anything new finished normally, so that is not an error.
func (c *CrawlSession) Err() error {
	if c.surface != nil && c.surface.stalled.Load() {
		return nil
	}
	return c.Ctx.Err()
}

// Close cancels the crawl session and closes the idle keep-alive connections
// of its http client, so that a finished crawl does not leave connections open
// in a long-running process.
func (c *CrawlSession) Close() {
	if c.CancelFunc != nil {
		c.CancelFunc()
	}
	closeIdleConnections(c.HttpClient)
}

// CloseIdleConnections closes the idle keep-alive connections of the http
// clients owned by the crawler, such as the known files client.
func (s *Shared) CloseIdleConnections() {
	closeIdleConnections(s.knownFilesClient)
}

func closeIdleConnections(client *retryablehttp.Client) {
	if client == nil {
		return
	}
	if client.HTTPClient != nil {
		client.HTTPClient.CloseIdleConnections()
	}
	if client.HTTPClient2 != nil {
		client.HTTPClient2.CloseIdleConnections()
	}
}

// canonicalSeedURL returns raw with the canonical spelling of its host, and raw
// itself when the host is already written that way or the URL cannot be read.
// The path, the query and the fragment are left exactly as the user wrote them.
func canonicalSeedURL(raw string) string {
	canonical := navigation.CanonicalURL(raw)
	if canonical == "" {
		return raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	canonicalParsed, err := url.Parse(canonical)
	if err != nil || canonicalParsed.Host == "" || parsed.Host == canonicalParsed.Host {
		return raw
	}
	parsed.Host = canonicalParsed.Host
	return parsed.String()
}

// seedAllowed reports whether the network policy accepts a seed, which is the
// only rule that decides whether its known files are read. The scope is not
// consulted: the seed is the url the caller named, so it is crawled whether or
// not -cs matches it, and reading its known files is part of crawling it. A
// regex such as -cs login would otherwise lose robots.txt and every in-scope
// entry it names, with nothing said about it.
func (s *Shared) seedAllowed(seed *url.URL) bool {
	if s.Options.NetworkPolicy == nil {
		return true
	}
	return ValidateNetworkPolicy(s.Options.NetworkPolicy, seed.String())
}

// NewCrawlSessionWithURL creates and initializes a new crawl session for the specified URL.
// It performs the following initialization steps:
//  1. Parses the target URL and extracts the hostname
//  2. Initializes the request queue with the configured strategy
//  3. Enqueues the initial URL and any known files for the target
//  4. Creates a context with optional timeout based on CrawlDuration setting
//  5. Sets up the HTTP client with response parsing callbacks
//
// Returns the initialized CrawlSession or an error if initialization fails.
func (s *Shared) NewCrawlSessionWithURL(URL string) (*CrawlSession, error) {
	parentCtx := s.Options.Options.Context
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	var (
		ctx    context.Context
		cancel context.CancelFunc
	)

	// the seed is requested in the canonical form of its host: net/http decides
	// which headers a redirect carries by comparing the first request's host
	// with the destination as text, and every hop this client resolves is
	// written in that canonical form, so the seed has to carry it too. The
	// session is still tracked under the spelling the caller passed, which is
	// the one its checkpoint and in-flight bookkeeping use.
	seed := URL
	URL = canonicalSeedURL(URL)
	parsed, err := urlutil.Parse(URL)
	if err != nil {
		return nil, errkit.Wrap(err, "could not parse root URL")
	}
	hostname := parsed.Hostname()

	queue, err := queue.New(s.Options.Options.Strategy)
	if err != nil {
		return nil, err
	}
	s.trackSession(seed, queue)
	resumeState := s.takeResumeState(seed)
	if resumeState != nil {
		s.setSessionResumed(queue, resumeState)
		s.restoreSeed(queue, resumeState)
	} else {
		root := &navigation.Request{Method: http.MethodGet, URL: URL, Depth: 0, SkipValidation: true}
		queue.Push(root, 0)
		// the root is crawled: a resumed run must not request it again when a
		// page links back to it
		s.markVisited(queue, s.uniqueKey(root))
	}

	// a seed the network policy denies is not asked for its known files: the
	// probe is a request of the crawl's own making, and the seed is only here
	// because a library caller named it, which the CLI would have filtered out.
	// The scope is not part of this check: robots.txt and the entries it names
	// belong to the seed whatever the crawl's scope is, so a crawl scoped to the
	// login path still reads them
	if s.KnownFiles != nil && resumeState == nil && s.seedAllowed(parsed.URL) {
		navigationRequests, err := s.KnownFiles.RequestWithContext(parentCtx, URL)
		if err != nil {
			gologger.Warning().Msgf("Could not parse known files for %s: %s\n", URL, err)
		}
		// The known files parsers do not know the seed, and an empty root
		// hostname fails the rdn and fqdn scope checks.
		for _, nr := range navigationRequests {
			nr.RootHostname = hostname
		}
		s.Enqueue(queue, navigationRequests...)
	}
	// The crawl duration starts after known files are read: a .DS_Store walk
	// waits out the request limiter for every folder it discovers, and those
	// waits must not spend the crawl's own time.
	if s.Options.Options.CrawlDuration.Seconds() > 0 {
		ctx, cancel = context.WithTimeout(parentCtx, s.Options.Options.CrawlDuration)
	} else {
		ctx, cancel = context.WithCancel(parentCtx)
	}
	s.sessionReady(queue)
	var scopeValidator ScopeValidator
	if s.Options.ScopeManager != nil || s.Options.NetworkPolicy != nil {
		scopeValidator = func(u *url.URL) bool {
			if s.Options.NetworkPolicy != nil && !ValidateNetworkPolicy(s.Options.NetworkPolicy, u.String()) {
				return false
			}
			if s.Options.ScopeManager == nil {
				return true
			}
			validated, err := s.Options.ScopeManager.Validate(u, hostname)
			if err != nil {
				return false
			}
			return validated
		}
	}
	var pageBudget PageBudget
	if s.Options.Options.MaxDomainPages > 0 {
		pageBudget = func() bool { return s.ReservePage(hostname) }
	}
	// the redirect callback below runs only once the session is returned
	var crawlSession *CrawlSession
	httpclient, _, err := BuildHttpClient(s.Options.Dialer, s.Options.Options, func(resp *http.Response, depth int) {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, int64(s.Options.Options.BodyReadSize)))
		// the hop is parsed like any page, so a compression the crawl asked for
		// and the client therefore left alone is undone here too
		if decoded, ok, err := DecodeContentEncoding(body, resp.Header.Get("Content-Encoding"), s.Options.Options.BodyReadSize); ok {
			body = decoded
		} else if err != nil {
			gologger.Debug().Msgf("could not decode the %s body of %s: %s", resp.Header.Get("Content-Encoding"), resp.Request.URL, err)
		}
		// only a body the limit cut can end inside a character, and a body in
		// another charset is left alone: its last byte is a whole character there
		if int64(len(body)) == int64(s.Options.Options.BodyReadSize) {
			body = utils.TrimCappedBody(body, resp.Header.Get("Content-Type"))
		}
		// the hop is parsed like any page, so its references are read in the
		// charset it declares, as the main path reads them: a link written in
		// another charset is a different URL if its bytes are taken as UTF-8
		// the hop is parsed like any page, so its body is decoded to text and its
		// references are read in the charset it declares. The charset is not
		// recorded on the response: header URLs such as Location resolve through
		// the document URL, and re-encoding that query would stop the crawl from
		// recognising the redirect the client already followed with the bytes the
		// server sent
		contentType := resp.Header.Get("Content-Type")
		textBody := utils.DecodeTextBody(string(body), contentType)
		reader, _ := goquery.NewDocumentFromReader(strings.NewReader(textBody))
		var technologyKeys []string
		if s.Options.Wappalyzer != nil {
			technologies := s.Options.Wappalyzer.Fingerprint(resp.Header, body)
			technologyKeys = mapsutil.GetKeys(technologies)
		}
		navigationResponse := &navigation.Response{
			Depth:         depth + 1,
			RootHostname:  hostname,
			Resp:          resp,
			Body:          textBody,
			Reader:        reader,
			Technologies:  technologyKeys,
			StatusCode:    resp.StatusCode,
			Headers:       utils.FlattenHeaders(resp.Header),
			KnowledgeBase: s.Options.BuildKnowledgeBase(textBody, resp.Request, resp),
		}
		found := s.Options.Parser.ParseResponse(navigationResponse)
		navigationRequests, target, key := splitFollowedRedirect(found, resp, scopeValidator)
		if s.redirectTargetIsNew(target) {
			// reported with the response the client follows to, see Do
			crawlSession.redirects.Store(key, target)
			if target.Depth <= s.Options.Options.MaxDepth {
				s.enqueueParents(queue, target)
			}
		}
		// a redirect response is a page of its own: what it links to is surface
		// the final response may not repeat
		s.ObservePage(crawlSession, found)
		s.Enqueue(queue, navigationRequests...)
	}, pageBudget, scopeValidator)
	if err != nil {
		cancel()
		return nil, errkit.Wrap(err, "could not create http client")
	}
	// the jar is applied to the transport, not to the requests alone: a cookie
	// a server sets on a redirect is on a response the client never hands back
	applyCookieJar(httpclient, s.Jar)
	var surface *surfaceTracker
	if s.Options.Options.StalePages > 0 {
		surface = newSurfaceTracker(s.Options.Options.StalePages)
	}
	crawlSession = &CrawlSession{
		surface:    surface,
		Ctx:        ctx,
		CancelFunc: cancel,
		URL:        parsed.URL,
		Hostname:   hostname,
		Queue:      queue,
		HttpClient: httpclient,
	}
	return crawlSession, nil
}

// redirectTargetIsNew reports whether a followed redirect target should be
// recorded for reporting. A target a resumed seed still has pending is
// reported by that seed's own fetch, so it is not recorded as a redirect too.
func (s *Shared) redirectTargetIsNew(target *navigation.Request) bool {
	if target == nil || s.isPending(target) {
		return false
	}
	return s.Options.UniqueFilter.UniqueURL(s.uniqueKey(target))
}

// splitFollowedRedirect separates the Location target of a redirect response
// from the requests found in it, in the Location header or in the body link most
// servers add, when the http client is about to follow it. The followed
// response is the one that gets parsed, so queueing the target as well would
// request it a second time. It also returns the URL the client will request,
// without its fragment.
func splitFollowedRedirect(found []*navigation.Request, resp *http.Response, inScope ScopeValidator) (kept []*navigation.Request, target *navigation.Request, key string) {
	location := resp.Header.Get("Location")
	if location == "" || resp.Request == nil {
		return found, nil, ""
	}
	resolved := navigation.ResolveReference(resp.Request.URL, location)
	if resolved == "" {
		return found, nil, ""
	}
	next, err := url.Parse(resolved)
	if err != nil || (inScope != nil && !inScope(next)) {
		return found, nil, ""
	}
	// the key is the URL the client asks for as it serializes it, which is what
	// reportFollowedRedirects looks up: a host that is not ASCII is written
	// escaped there, while the resolved form keeps the name as it was read
	key = next.String()
	for _, nr := range found {
		// a request carrying custom fields is not the same request as the
		// Location one, even at the same URL: the fields are the only place
		// its match survives, and the followed response may not repeat them
		method := nr.Method
		if method == "" {
			method = http.MethodGet
		}
		// a request that is not the followed GET is a request of its own: a form
		// the redirect body posts to the same URL is submitted, not suppressed
		if navigation.CanonicalURL(nr.URL) != navigation.CanonicalURL(key) ||
			len(nr.CustomFields) > 0 || !strings.EqualFold(method, http.MethodGet) {
			kept = append(kept, nr)
		} else if target == nil || nr.Attribute == "location" {
			target = nr
		}
	}
	return kept, target, key
}

// reportFollowedRedirects reports the targets the http client followed redirects
// to. The final target carries the response the client ended up with, so its
// status, headers and body reach the output filters like any other result; a
// target in the middle of a chain has no response of its own.
func (s *Shared) reportFollowedRedirects(crawlSession *CrawlSession, resp *navigation.Response, err error) {
	if resp == nil || resp.Resp == nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.URL != "" {
			if parsed, parseErr := url.Parse(urlErr.URL); parseErr == nil {
				parsed.Fragment = ""
				if value, ok := crawlSession.redirects.LoadAndDelete(parsed.String()); ok {
					s.Output(value.(*navigation.Request), nil, err)
				}
			}
		}
		return
	}
	for r := resp.Resp; r != nil && r.Request != nil; r = r.Request.Response {
		u := *r.Request.URL
		u.Fragment = ""
		value, ok := crawlSession.redirects.LoadAndDelete(u.String())
		if !ok {
			continue
		}
		if r == resp.Resp {
			s.Output(value.(*navigation.Request), resp, nil)
		} else {
			s.Output(value.(*navigation.Request), nil, nil)
		}
	}
}

// DoRequestFunc is a function type for executing navigation requests.
// Implementations should perform the actual HTTP request or browser navigation
// and return the response or an error. This allows different crawling strategies
// (standard HTTP vs. headless browser) to provide their own request logic.
type DoRequestFunc func(crawlSession *CrawlSession, req *navigation.Request) (*navigation.Response, error)

// AcceptRequest returns the request in a popped queue item when it is a URL
// that passes the path and scope filters.
func (s *Shared) AcceptRequest(crawlSession *CrawlSession, item interface{}) (req *navigation.Request, inScope, ok bool) {
	req, ok = item.(*navigation.Request)
	if !ok {
		return nil, false, false
	}

	if !utils.IsURL(req.URL) {
		if s.Options.Options.OnSkipURL != nil {
			s.Options.Options.OnSkipURL(req.URL)
		}
		gologger.Debug().Msgf("`%v` not a url. skipping", req.URL)
		return nil, false, false
	}

	validatePath := s.Options.ValidateCrawlPath
	if req.Attribute == utils.SourceMapAttribute {
		validatePath = s.Options.ValidateSourceMapPath
	}
	if !validatePath(req.URL) {
		gologger.Debug().Msgf("`%v` filtered path. skipping", req.URL)
		return nil, false, false
	}

	inScope, scopeErr := s.Options.ValidateScope(req.URL, crawlSession.Hostname)
	if scopeErr != nil {
		gologger.Debug().Msgf("Error validating scope for `%v`: %v. skipping", req.URL, scopeErr)
		return nil, false, false
	}
	if !req.SkipValidation && !inScope {
		gologger.Debug().Msgf("`%v` not in scope. skipping", req.URL)
		return nil, false, false
	}
	return req, inScope, true
}

// Do executes the main crawling loop for the given crawl session.
// It processes items from the queue concurrently (respecting the Concurrency limit),
// validates each request (URL format, path filters, scope), applies rate limiting
// and delays, executes the request using the provided doRequest function, writes
// results to output, and enqueues any newly discovered URLs from responses.
//
// The method returns when the queue is empty or the session context is cancelled
// (due to timeout or manual cancellation). Returns an error if the context is cancelled.
func (s *Shared) Do(crawlSession *CrawlSession, doRequest DoRequestFunc) error {
	wg := sizedwaitgroup.New(s.Options.Options.Concurrency)
	for item := range crawlSession.Queue.PopWithContext(crawlSession.Ctx) {
		if crawlSession.Ctx.Err() != nil {
			break
		}

		req, inScope, ok := s.AcceptRequest(crawlSession, item)
		if !ok {
			crawlSession.Queue.DoneItem(item)
			continue
		}
		// A plain HTTP request cannot open a WebSocket, so the endpoint is
		// reported as found rather than fetched.
		if utils.IsWebSocketURL(req.URL) {
			if inScope {
				s.Output(req, nil, nil)
			}
			// released like any other popped item: Done alone would leave it
			// tracked as in flight and a resumed run would report it again
			crawlSession.Queue.DoneItem(item)
			continue
		}

		wg.Add()
		go func() {
			defer wg.Done()
			defer crawlSession.Queue.DoneItem(item)

			reqHost := RequestHost(req.URL, crawlSession.Hostname)

			// Race Take() against the session context so that workers
			// don't block shutdown waiting for the next limiter tick
			// (the limiter is bound to options.Context, not the session).
			//
			// Note: when the session is cancelled mid-Take, this inner
			// goroutine outlives the worker and stays blocked on the
			// limiter until the next tick or until RateLimit.Stop() is
			// called by CrawlerOptions.Close(). The leak is therefore
			// bounded by Close() and acceptable.
			takeDone := make(chan struct{})
			go func() {
				s.TakeRateLimits(reqHost)
				close(takeDone)
			}()
			select {
			case <-crawlSession.Ctx.Done():
				s.markDropped(crawlSession.Queue, s.uniqueKey(req), req)
				return
			case <-takeDone:
			}
			if err := s.ApplyBackoffContext(crawlSession.Ctx, reqHost); err != nil {
				s.markDropped(crawlSession.Queue, s.uniqueKey(req), req)
				return
			}

			if crawlSession.Ctx.Err() != nil {
				s.markDropped(crawlSession.Queue, s.uniqueKey(req), req)
				return
			}

			// Context-aware delay
			if s.Options.Options.Delay > 0 {
				select {
				case <-crawlSession.Ctx.Done():
					s.markDropped(crawlSession.Queue, s.uniqueKey(req), req)
					return
				case <-time.After(time.Duration(s.Options.Options.Delay) * time.Second):
				}
			}

			if !s.ReservePage(crawlSession.Hostname) {
				s.markDropped(crawlSession.Queue, s.uniqueKey(req), req)
				return
			}

			resp, err := doRequest(crawlSession, req)

			respHost := ResponseHost(resp, reqHost)
			if resp != nil && IsThrottled(resp.StatusCode) {
				s.RecordThrottle(respHost, resp.StatusCode, ResponseRetryAfter(resp))
			} else if resp != nil {
				s.RecordSuccess(respHost)
			}

			// Classify before the result is written: a sign-in page's form is
			// not part of what the crawl found, so it never reaches the output.
			var verdict classify.Verdict
			if resp != nil {
				verdict = s.PageVerdict(req, resp)
				if verdict.SkipForms() {
					resp.Forms = nil
				}
			}
			if inScope {
				s.Output(req, resp, err)
			}
			s.reportFollowedRedirects(crawlSession, resp, err)

			if resp != nil && s.StopForBlock(resp.Resp, req.URL) {
				return
			}
			if err != nil {
				gologger.Warning().Msgf("Could not request seed URL %s: %s\n", req.URL, err)
				outputError := &output.Error{
					Timestamp: time.Now(),
					Endpoint:  req.URL,
					Source:    req.Source,
					Error:     err.Error(),
				}
				_ = s.Options.OutputWriter.WriteErr(outputError)
				return
			}
			if resp != nil && resp.Resp == nil && err == nil {
				// a page the content filters dropped was fetched and adds no surface
				s.ObservePage(crawlSession, nil)
				return
			}
			if resp == nil || resp.Resp == nil || resp.Reader == nil {
				return
			}
			if s.Options.Options.DisableRedirects && resp.IsRedirect() {
				return
			}
			// An error document, a soft 404 and a challenge page carry links of
			// their own template, not of the site: the page is reported, its
			// links are not followed.
			skip, wsdlOnly := s.PageParsePlan(req, resp, verdict)
			if skip {
				s.warnPageVerdict(RespondingHost(resp.Resp, req.URL), verdict)
			}
			if skip && !wsdlOnly {
				s.ObservePage(crawlSession, nil)
				return
			}

			navigationRequests := s.Options.Parser.ParseResponse(resp)
			if wsdlOnly {
				// The probe was built from the URL the response came from, which
				// is the URL after any redirect the client followed, not the URL
				// that was asked for.
				navigationRequests = WsdlProbes(navigationRequests, resp.Resp.Request.URL.String())
			}
			s.ObservePage(crawlSession, navigationRequests)
			s.Enqueue(crawlSession.Queue, navigationRequests...)
		}()
	}
	wg.Wait()
	return crawlSession.Err()
}

// WsdlProbes keeps the requests that ask a service for its WSDL, which is the
// only request an error document of a .asmx or .svc URL still carries. Only the
// probe for the URL that was requested is kept: an error body's own link to
// another path or another host with ?wsdl is not this service's probe.
func WsdlProbes(requests []*navigation.Request, requestURL string) []*navigation.Request {
	service, err := url.Parse(requestURL)
	if err != nil {
		return nil
	}
	kept := make([]*navigation.Request, 0, len(requests))
	for _, nr := range requests {
		if nr == nil {
			continue
		}
		parsed, err := url.Parse(nr.URL)
		if err != nil {
			continue
		}
		if _, ok := parsed.Query()["wsdl"]; !ok {
			continue
		}
		if !sameService(parsed, service) {
			continue
		}
		kept = append(kept, nr)
	}
	return kept
}

// sameService reports whether u addresses the service the response came from:
// the same scheme, host and path. The paths are compared with their dot
// segments removed: the probe is built from the seed as it was written, and the
// parser resolves its links, so a seed of /a/../b.asmx and the probe's own
// /b.asmx are the same service.
func sameService(u, service *url.URL) bool {
	return strings.EqualFold(u.Scheme, service.Scheme) &&
		strings.EqualFold(u.Host, service.Host) &&
		cleanServicePath(u) == cleanServicePath(service)
}

// cleanServicePath returns the path of u with its dot segments resolved. The
// path stays escaped: %2F is a separator the server did not send, so decoding
// it would make /a%2Fb and /a/b the same endpoint.
func cleanServicePath(u *url.URL) string {
	if u == nil {
		return ""
	}
	return path.Clean("/" + strings.TrimPrefix(u.EscapedPath(), "/"))
}

// waitKnownFilesSlot applies the crawl request limits (rate limit, backoff and
// delay) before a referenced sitemap or a folder's .DS_Store is fetched.
func (s *Shared) waitKnownFilesSlot(ctx context.Context, u *url.URL) error {
	host := RequestHost(u.String(), "")
	takeDone := make(chan struct{})
	go func() {
		s.TakeRateLimits(host)
		close(takeDone)
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-takeDone:
	}
	if err := s.ApplyBackoffContext(ctx, host); err != nil {
		return err
	}
	if s.Options.Options.Delay > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(s.Options.Options.Delay) * time.Second):
		}
	}
	return ctx.Err()
}

// depthIdentity keys the beyond-depth and out-of-scope report dedupe.
// reqUrl already carries the HTTP method for POST/PUT/PATCH/DELETE via uniqueKey,
// and falls back to a method-aware identity when RequestURL is empty (for
// example HEAD or OPTIONS).
func depthIdentity(nr *navigation.Request, reqUrl string) string {
	if reqUrl != "" {
		return reqUrl
	}
	return nr.Method + "\x00" + nr.URL + "\x00" + nr.Body
}
