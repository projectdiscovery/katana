package types

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	logutil "github.com/projectdiscovery/utils/log"
)

// OnResultCallback (output.Result)
type OnResultCallback func(output.Result)

// OnSkipURLCallback (string)
type OnSkipURLCallback func(string)

// BlockedHost describes a host whose bot protection rejected the crawler.
type BlockedHost struct {
	// Host is the host that sent the blocking response.
	Host string
	// Protection names the bot protection, such as "Cloudflare challenge",
	// "DataDome", "PerimeterX" or "Akamai".
	Protection string
	// URL is the URL whose response was blocked: the first one seen for Host.
	URL string
}

// OnBlockedCallback (BlockedHost)
type OnBlockedCallback func(BlockedHost)

type Options struct {
	// URLs contains a list of URLs for crawling
	URLs goflags.StringSlice
	// Resume the scan from the state stored in the resume config file
	Resume string
	// Exclude host matching specified filter ('cdn', 'private-ips', cidr, ip, regex)
	Exclude goflags.StringSlice
	// Scope contains a list of regexes for in-scope URLS
	Scope goflags.StringSlice
	// OutOfScope contains a list of regexes for out-scope URLS
	OutOfScope goflags.StringSlice
	// NoScope disables host based default scope
	NoScope bool
	// DisplayOutScope displays out of scope items in results
	DisplayOutScope bool
	// ExtensionsMatch contains extensions to match explicitly
	ExtensionsMatch goflags.StringSlice
	// ExtensionFilter contains additional items for filter list
	ExtensionFilter goflags.StringSlice
	// NoDefaultExtFilter removes the default extensions from the filter list
	NoDefaultExtFilter bool
	// OutputMatchCondition is the condition to match output
	OutputMatchCondition string
	// OutputFilterCondition is the condition to filter output
	OutputFilterCondition string
	// MaxDepth is the maximum depth to crawl
	MaxDepth int
	// BodyReadSize is the maximum size of response body to read
	BodyReadSize int
	// Timeout is the time to wait for request in seconds
	Timeout int
	// TimeStable is the time to wait until the page is stable
	TimeStable int
	// CrawlDuration is the duration in seconds to crawl target from
	CrawlDuration time.Duration
	// MaxFailureCount is the maximum number of consecutive failures before stopping
	MaxFailureCount int
	// Delay is the delay between each crawl requests in seconds
	Delay int
	// RateLimit is the maximum number of requests to send per second
	RateLimit int
	// Retries is the number of retries to do for request
	Retries int
	// RateLimitMinute is the maximum number of requests to send per minute
	RateLimitMinute int
	// HostRateLimit is the maximum number of requests to send per second per host
	HostRateLimit int
	// HostRateLimitMinute is the maximum number of requests to send per minute per host
	HostRateLimitMinute int
	// Concurrency is the number of concurrent crawling goroutines
	Concurrency int
	// Parallelism is the number of urls processing goroutines
	Parallelism int
	// FormConfig is the path to the form configuration file
	FormConfig string
	// Proxy is the URL for the proxy server
	Proxy string
	// Strategy is the crawling strategy. depth-first, breadth-first or priority
	Strategy string
	// FieldScope is the scope field for default DNS scope
	FieldScope string
	// OutputFile is the file to write output to
	OutputFile string
	// KnownFiles enables crawling of knows files like robots.txt, sitemap.xml, etc
	KnownFiles string
	// Fields is the fields to format in output
	Fields string
	// StoreFields is the fields to store in separate per-host files
	StoreFields string
	// FieldConfig is the path to the custom field configuration file
	FieldConfig string
	// NoColors disables coloring of response output
	NoColors bool
	// JSON enables writing output in JSON format
	JSON bool
	// ExcludeOutputFields is the list of fields to exclude from the output
	ExcludeOutputFields goflags.StringSlice
	// ListOutputFields is the list of fields
	ListOutputFields bool
	// Silent shows only output
	Silent bool
	// Verbose specifies showing verbose output
	Verbose bool
	// TechDetect enables technology detection
	TechDetect bool
	// EnableDiagnostics enables diagnostics
	EnableDiagnostics bool
	// Version enables showing of crawler version
	Version bool
	// ScrapeJSResponses enables scraping of relative endpoints from javascript
	ScrapeJSResponses bool
	// ScrapeJSLuiceResponses enables scraping of endpoints from javascript using jsluice
	ScrapeJSLuiceResponses bool
	// CustomHeaders is a list of custom headers to add to request
	CustomHeaders goflags.StringSlice
	// HostHeaders are host=Name: value headers sent only to that exact host
	HostHeaders goflags.StringSlice
	// Headless enables headless scraping
	Headless bool
	// Interactive explores browser UI states with depth-first clicks.
	Interactive           bool
	InteractionDepth      int
	InteractionSelector   string
	InteractionExclude    string
	InteractionMaxStates  int
	InteractionMaxActions int
	InteractionSettle     time.Duration
	InteractionDuration   time.Duration
	// HeadlessHybrid enables headless hybrid scraping
	HeadlessHybrid bool
	// BrowserAgents is the number of isolated Chrome instances used by hybrid
	// crawling. Values below 2 keep a single browser.
	BrowserAgents int
	// AutomaticFormFill enables optional automatic form filling and submission
	AutomaticFormFill bool
	// AllowDestructiveActions lets headless crawling click controls and submit
	// forms that look irreversible, such as delete, pay or log out
	AllowDestructiveActions bool
	// FormExtraction enables extraction of form, input, textarea & select elements
	FormExtraction bool
	// UseInstalledChrome skips chrome install and use local instance
	UseInstalledChrome bool
	// ShowBrowser specifies whether the show the browser in headless mode
	ShowBrowser bool
	// BlockResources lists resource types (image, media, font) the headless
	// browser does not download
	BlockResources goflags.StringSlice
	// HeadlessOptionalArguments specifies optional arguments to pass to Chrome
	HeadlessOptionalArguments goflags.StringSlice
	// HeadlessNoSandbox specifies if chrome should be start in --no-sandbox mode
	HeadlessNoSandbox bool
	// SystemChromePath : Specify the chrome binary path for headless crawling
	SystemChromePath string
	// ChromeWSUrl : Specify the Chrome debugger websocket url for a running Chrome instance to attach to
	ChromeWSUrl string
	// ChromeWSHeaders : Headers ("Name: Value") sent when connecting to ChromeWSUrl, for example an Authorization header
	ChromeWSHeaders goflags.StringSlice
	// OnResult allows callback function on a result
	OnResult OnResultCallback
	// OnSkipURL allows callback function on a skipped url
	OnSkipURL OnSkipURLCallback
	// OnBlocked is called once per host when bot protection rejects the
	// crawler, at the point where katana logs "<host> is blocked by ...".
	// Responses from that host are not parsed for links, so a blocked seed
	// ends the crawl of that host. It may be called from several goroutines.
	OnBlocked OnBlockedCallback
	// Context is an optional parent context for the crawl lifecycle.
	// When set, cancelling this context stops the rate limiter, crawl session,
	// queue, known-files requests, and headless browser.
	// Defaults to context.Background() if nil.
	Context context.Context `json:"-" yaml:"-"`
	// StoreResponse specifies if katana should store http requests/responses
	StoreResponse bool
	// StoreResponseDir specifies if katana should use a custom directory to store http requests/responses
	StoreResponseDir string
	// NoClobber specifies if katana should overwrite existing output files
	NoClobber bool
	// StoreFieldDir specifies if katana should use a custom directory to store fields
	StoreFieldDir string
	// OmitRaw omits raw requests/responses from the output
	OmitRaw bool
	// OmitBody omits the response body from the output
	OmitBody bool
	// HARFile is the file to write requests and responses to in HAR format
	HARFile string
	// ChromeDataDir : 	Specify the --user-data-dir to chrome binary to preserve sessions
	ChromeDataDir string
	// HeadlessNoIncognito specifies if chrome should be started without incognito mode
	HeadlessNoIncognito bool
	// XhrExtraction extract xhr requests
	XhrExtraction bool
	// HealthCheck determines if a self-healthcheck should be performed
	HealthCheck bool
	// PprofServer enables pprof server
	PprofServer bool
	// ShowStatistics prints crawl progress every StatsInterval seconds
	ShowStatistics bool
	// StatsInterval is the number of seconds between statistics updates
	StatsInterval int
	// ErrorLogFile specifies a file to write with the errors of all requests
	ErrorLogFile string
	// Resolvers contains custom resolvers
	Resolvers goflags.StringSlice
	// OutputTemplate enables custom output template
	OutputTemplate string
	// OutputMatchRegex is the regex to match output url
	OutputMatchRegex goflags.StringSlice
	// OutputFilterRegex is the regex to filter output url
	OutputFilterRegex goflags.StringSlice
	// FilterRegex is the slice regex to filter url
	FilterRegex []*regexp.Regexp
	// MatchRegex is the slice regex to match url
	MatchRegex []*regexp.Regexp
	//DisableUpdateCheck disables automatic update check
	DisableUpdateCheck bool
	//IgnoreQueryParams ignore crawling same path with different query-param values
	IgnoreQueryParams bool
	// FilterSimilar filters crawling of similar looking URLs
	// by normalizing variable path segments (IDs, UUIDs, hashes, dates)
	FilterSimilar bool
	// FilterSimilarThreshold is the number of distinct values at a path position
	// before it is treated as a parameter (default 10, lower = more aggressive)
	FilterSimilarThreshold int
	// RewalkSample is how many headless paths to clean-session rewalk after crawl (0 = off)
	RewalkSample int
	// LinkIdentityBudget is how many near-duplicate doors to enqueue per page (headless, 0 = off)
	LinkIdentityBudget int
	// HeadlessAgents are the identities to crawl as, at the same time: anon or
	// username:password each (headless only; one identity with -cdd/-cwu)
	HeadlessAgents goflags.StringSlice
	// ExplosionBudget is how many near-duplicate pages to explore links from (headless, 0 = off)
	ExplosionBudget int
	// ExplosionHamming is the simhash distance for explosion clustering (0 or less = 3)
	ExplosionHamming int
	// CrawlStrategy is fast|balanced|thorough (-crawl-strategy / -cstr); when set it fills unset headless cartography knobs
	CrawlStrategy string
	// ExplicitFlags records CLI flag names explicitly set by the user so
	// presets like -crawl-strategy do not overwrite explicit flags.
	ExplicitFlags map[string]bool `json:"-"`
	// Debug
	Debug bool
	// TlsImpersonate enables experimental tls ClientHello randomization for standard crawler
	TlsImpersonate bool
	// DisableRedirects disables the following of redirects
	DisableRedirects bool
	// PageContentSimilar enables optional Layer-2 content similarity filtering
	PageContentSimilar bool
	// SimilarityDeduplication is a deprecated alias for PageContentSimilar (-sdd)
	SimilarityDeduplication bool
	// PageContentSimilarMode is simhash, tfidf, or bm25 (default simhash)
	PageContentSimilarMode string
	// PageContentSimilarDistance is the max SimHash Hamming distance (default 3)
	PageContentSimilarDistance int
	// PageContentSimilarThresholdStr is the min TF-IDF/BM25 score string (default 0.85)
	PageContentSimilarThresholdStr string
	// PageContentSimilarBudget is how many pages per similarity cluster to fully process (default 1)
	PageContentSimilarBudget int
	// PathClimb enables path expansion (auto crawl discovered paths)
	PathClimb bool
	// DisableUniqueFilter disables duplicate content filtering
	DisableUniqueFilter bool
	// MaxOnclickLinks is the maximum number of onclick links to process per page (default: 10)
	MaxOnclickLinks int
	// PageLoadStrategy specifies how to wait for pages to load (heuristic, load, domcontentloaded, networkidle, none)
	PageLoadStrategy string
	// DOMWaitTime is the time in seconds to wait after domcontentloaded strategy (default: 5)
	DOMWaitTime int
	// MaxScrollSteps is the maximum number of viewport scrolls used to reveal
	// lazy-loaded content before headless navigation discovery (0 disables it).
	MaxScrollSteps        int
	CaptchaSolverProvider string
	CaptchaSolverAPIKey   string
	// AIProvider answers crawl decisions: openai (any OpenAI compatible API) or jev
	AIProvider string
	// AIURL is the API base URL, required for openai and optional for jev
	AIURL      string
	AIModel    string
	AIAPIKey   string
	AIRecord   string
	AIReplay   string
	AIMaxCalls int
	// KnowledgeBase enables knowledge base classification using dit
	KnowledgeBase bool
	// Secrets enables the knowledgebase secrets extractor (Titus-backed)
	Secrets bool
	// ValidateSecrets enables live API validation of detected secrets.
	// Validation sends a real request to the credential's provider, which logs
	// against the credential owner, so it is opt-in.
	ValidateSecrets bool
	// Endpoints enables the knowledgebase endpoints extractor (classifies REST,
	// GraphQL, SOAP, AJAX/XHR requests).
	Endpoints bool
	// FilterPageType filters results by page type
	FilterPageType goflags.StringSlice
	// TagEndpoints tags endpoints by function in output (e.g. login, upload, graphql, idor-candidate)
	TagEndpoints bool
	// MatchTags matches results containing at least one of these endpoint function tags
	MatchTags goflags.StringSlice
	// FilterTags filters out results containing any of these endpoint function tags
	FilterTags goflags.StringSlice
	// AuthCredentials holds username:password for automatic login
	AuthCredentials string
	// RecordedFlow is the path to a Chrome DevTools Recorder JSON (or an explicit
	// LoginStep list) replayed once in headless mode before crawling starts.
	RecordedFlow string
	// MaxDomainPages is the maximum number of pages to crawl per domain (0 = unlimited)
	MaxDomainPages int
	// StalePages stops a crawl once this many consecutive pages added no new
	// path, query parameter or form (0 = never stop early)
	StalePages int
}

func (options *Options) ParseCustomHeaders() map[string]string {
	customHeaders := make(map[string]string)
	for _, v := range options.CustomHeaders {
		if headerParts := strings.SplitN(v, ":", 2); len(headerParts) >= 2 {
			name := strings.Trim(headerParts[0], " ")
			if name == "" {
				continue
			}
			customHeaders[name] = strings.Trim(headerParts[1], " ")
		}
	}
	return customHeaders
}

// isHeadlessFlagToken reports whether a token names a browser switch rather than
// continuing the value of the switch before it. Chrome writes its switches with
// one or two leading dashes, so "-no-sandbox" and "--no-sandbox" are the same
// switch, and a token with no dash is a value: the character after the dashes
// has to be a letter, which keeps a negative number a value.
func isHeadlessFlagToken(token string) bool {
	trimmed := strings.TrimLeft(token, "-")
	if trimmed == token || trimmed == "" {
		return false
	}
	// the token is UTF-8: reading trimmed[0] would test the first byte of a
	// multi-byte character, and a leading non-breaking space would read as a
	// letter and turn a value into a switch.
	first, _ := utf8.DecodeRuneInString(trimmed)
	return unicode.IsLetter(first)
}

// isHeadlessSwitchName reports whether the part of an item before its first
// equals sign is a switch name: letters, digits and hyphens, with a letter first
// after any leading dashes. rod strips the dashes, so "proxy-server=x" is a
// switch while a path or a URL such as "/tmp/a=b" is a value.
func isHeadlessSwitchName(key string) bool {
	trimmed := strings.TrimLeft(strings.TrimSpace(key), "-")
	if trimmed == "" {
		return false
	}
	for i, r := range trimmed {
		if i == 0 && !unicode.IsLetter(r) {
			return false
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' {
			return false
		}
	}
	return true
}

func (options *Options) ParseHeadlessOptionalArguments() map[string]string {
	var (
		lastKey           string
		optionalArguments = make(map[string]string)
	)
	// Chrome treats "-x" and "--x" as the same switch, and rod normalizes the
	// names before the launcher sees them. Keeping both spellings would leave
	// which value the browser gets to map iteration order, so the map holds one
	// entry per switch and the last spelling wins, as it does for a repeated
	// flag on a command line.
	spellings := make(map[string]string)
	setSwitch := func(key, value string) {
		normalized := strings.TrimLeft(key, "-")
		if previous, ok := spellings[normalized]; ok && previous != key {
			delete(optionalArguments, previous)
		}
		spellings[normalized] = key
		optionalArguments[key] = value
		lastKey = key
	}
	// A bare switch is held back until the next item is known. "-window-size,1920"
	// writes a switch and its value as two items, which the launcher cannot use:
	// committing the switch with no value would overwrite the browser's own
	// default, so the pair is dropped and validation reports the form. The item
	// after a bare switch is never a continuation of the switch before it.
	pending := ""
	flush := func() {
		if pending != "" {
			setSwitch(pending, "")
			pending = ""
		}
	}
	for _, v := range options.HeadlessOptionalArguments {
		if v == "" {
			continue
		}
		if argParts := strings.SplitN(v, "=", 2); len(argParts) >= 2 {
			if pending != "" && !isHeadlessSwitchName(argParts[0]) {
				// a value that contains "=", such as a path or a query string,
				// after a bare switch is that switch's separated value
				pending = ""
				lastKey = ""
				continue
			}
			flush()
			key := strings.TrimSpace(argParts[0])
			value := strings.TrimSpace(argParts[1])
			if key != "" && value != "" {
				setSwitch(key, value)
			} else {
				lastKey = ""
			}
			continue
		}
		// the token is classified without its surrounding spaces, which goflags
		// keeps when a list is written with a space after a comma
		name := strings.TrimSpace(v)
		if name == "" && pending != "" {
			// a whitespace-only item says nothing about the switch before it, so
			// it is not the value that would drop the pair
			continue
		}
		if isHeadlessFlagToken(name) {
			flush()
			pending = name
			lastKey = ""
			continue
		}
		if pending != "" {
			pending = ""
			lastKey = ""
			continue
		}
		if lastKey != "" {
			// the raw item is kept, so a value that contains a space keeps it
			optionalArguments[lastKey] += "," + v
		}
	}
	flush()
	return optionalArguments
}

// HeadlessSwitchesWithSeparatedValues returns the browser switches that are
// written as a bare switch followed by a value item, such as
// "-window-size,1920". A switch and its value have to be one item
// ("-window-size=1920"); the parser drops such a pair instead of starting the
// browser with an empty value, so validation reports the form to the user.
func (options *Options) HeadlessSwitchesWithSeparatedValues() []string {
	var switches []string
	pending := ""
	for _, v := range options.HeadlessOptionalArguments {
		if v == "" {
			continue
		}
		if key, _, ok := strings.Cut(v, "="); ok {
			if pending != "" && !isHeadlessSwitchName(key) {
				switches = append(switches, pending)
			}
			pending = ""
			continue
		}
		name := strings.TrimSpace(v)
		if name == "" {
			// a whitespace-only item says nothing about the switch before it
			continue
		}
		if isHeadlessFlagToken(name) {
			pending = name
			continue
		}
		if pending != "" {
			switches = append(switches, pending)
			pending = ""
		}
	}
	return switches
}

func (options *Options) ShouldResume() bool {
	return options.Resume != "" && fileutil.FileExists(options.Resume)
}

// ValidateAIProvider rejects unknown providers; an empty one means openai.
func (options *Options) ValidateAIProvider() error {
	switch options.AIProvider {
	case "", "openai", "jev":
		return nil
	}
	return errkit.Newf("invalid -ai-provider %q, use openai or jev", options.AIProvider)
}

// AILive reports whether crawl decisions go to a provider rather than a replay.
// Jev has a default API url, so it does not need -ai-url.
func (options *Options) AILive() bool {
	return options.AIURL != "" || options.AIProvider == "jev"
}

// ConfigureOutput configures the output logging levels to be displayed on the screen
func (options *Options) ConfigureOutput() {
	if options.Silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	} else if options.Verbose {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	} else if options.Debug {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelDebug)
	} else {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	}

	logutil.DisableDefaultLogger()
}

// ContentSimilarityEnabled reports whether Layer-2 page content similarity is on.
func (options *Options) ContentSimilarityEnabled() bool {
	return options.PageContentSimilar || options.SimilarityDeduplication
}

// PageContentSimilarThreshold parses the TF-IDF/BM25 score threshold.
func (options *Options) PageContentSimilarThreshold() float64 {
	if options.PageContentSimilarThresholdStr == "" {
		return similarityDefaultScore
	}
	v, err := strconv.ParseFloat(options.PageContentSimilarThresholdStr, 64)
	if err != nil || v <= 0 || v > 1 {
		gologger.Warning().Msgf("Invalid page-content-similar-threshold %q, using %.2f", options.PageContentSimilarThresholdStr, similarityDefaultScore)
		return similarityDefaultScore
	}
	return v
}

const similarityDefaultScore = 0.85
