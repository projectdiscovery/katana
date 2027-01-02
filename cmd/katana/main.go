package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/internal/runner"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	pprofutils "github.com/projectdiscovery/utils/pprof"
	sliceutil "github.com/projectdiscovery/utils/slice"
	"github.com/projectdiscovery/utils/structs"
	"github.com/rs/xid"
	"gopkg.in/yaml.v3"
)

var (
	cfgFile string
	options = &types.Options{}
)

func main() {
	flagSet, err := readFlags()
	handleError("Could not read flags", err)

	if options.ListOutputFields {
		gologger.Info().Msgf("Available fields for JSON output:")

		fields := []string{}
		topFields, _ := structs.GetStructFields(output.Result{})
		fields = append(fields, topFields...)
		reqFields, _ := structs.GetStructFields(navigation.Request{})
		fields = append(fields, reqFields...)
		respFields, _ := structs.GetStructFields(navigation.Response{})
		fields = append(fields, respFields...)

		sort.Strings(fields)
		fields = sliceutil.PruneEmptyStrings(sliceutil.Dedupe(fields))

		for _, field := range fields {
			fmt.Println(field)
		}
		os.Exit(0)
	}

	if options.HealthCheck {
		gologger.Print().Msgf("%s\n", runner.DoHealthCheck(options, flagSet))
		os.Exit(0)
	}

	katanaRunner, err := runner.New(options)
	if err != nil || katanaRunner == nil {
		if options.Version {
			return
		}
		gologger.Error().Msgf("could not create runner: %s\n", err)
		// a runner that could not be created is a failed run, not a quiet no-op
		os.Exit(1)
	}
	defer func() {
		if err := katanaRunner.Close(); err != nil {
			gologger.Error().Msgf("Error closing katana runner: %v\n", err)
		}
	}()

	// close handler
	resumeFilename := defaultResumeFilename()
	setupCloseHandler(katanaRunner, resumeFilename)

	var pprofServer *pprofutils.PprofServer
	if options.PprofServer {
		pprofServer = pprofutils.NewPprofServer()
		pprofServer.Start()
	}
	defer func() {
		if pprofServer != nil {
			defer pprofServer.Stop()
		}
	}()

	if err := katanaRunner.ExecuteCrawling(); err != nil {
		gologger.Fatal().Msgf("could not execute crawling: %s", err)
	}

	// A signal can arrive just as the crawl finishes: wait for the save the
	// handler started and exit with its status, so this path does not remove
	// the checkpoint it wrote. Once the crawl is marked completed, a later
	// signal no longer saves a checkpoint for a crawl that finished.
	if !crawlState.CompareAndSwap(crawlRunning, crawlCompleted) {
		<-saveDone
		os.Exit(int(saveExitCode.Load()))
	}

	dedupeStoredFields()

	// Remove the resume file if it exists
	if fileutil.FileExists(resumeFilename) {
		if err := os.Remove(resumeFilename); err != nil {
			gologger.Warning().Msgf("Failed to remove resume file: %v", err)
		}
	}
}

const defaultBodyReadSize = 4 * 1024 * 1024

// dedupeStoredFields removes duplicate lines from the per-host files written
// by -store-field. The files are opened in append mode, so repeated runs
// accumulate duplicates. Only the files this run wrote to are cleaned: a
// custom -store-field-dir can hold other files, even ones named like the
// stored ones, and those are left as they are.
func dedupeStoredFields() {
	for _, path := range output.StoredFieldFiles() {
		_ = fileutil.DedupeLines(path)
	}
}

func readFlags() (*goflags.FlagSet, error) {
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription(`Katana is a fast crawler focused on execution in automation pipelines offering both headless and non-headless crawling.`)

	// Input group
	flagSet.CreateGroup("input", "Input",
		flagSet.StringSliceVarP(&options.URLs, "list", "u", nil, "target url / list to crawl", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.StringVar(&options.Resume, "resume", "", "resume scan using resume.cfg"),
		flagSet.StringSliceVarP(&options.Exclude, "exclude", "e", nil, "exclude host matching specified filter ('cdn', 'private-ips', cidr, ip, regex)", goflags.CommaSeparatedStringSliceOptions),
	)

	// Configuration group
	flagSet.CreateGroup("config", "Configuration",
		flagSet.StringSliceVarP(&options.Resolvers, "resolvers", "r", nil, "list of custom resolver (file or comma separated)", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.IntVarP(&options.MaxDepth, "depth", "d", 3, "maximum depth to crawl"),
		flagSet.BoolVarP(&options.ScrapeJSResponses, "js-crawl", "jc", false, "enable endpoint parsing / crawling in javascript files and their source maps"),
		flagSet.BoolVarP(&options.ScrapeJSLuiceResponses, "jsluice", "jsl", false, "enable jsluice parsing in javascript file (memory intensive)"),
		flagSet.DurationVarP(&options.CrawlDuration, "crawl-duration", "ct", 0, "maximum duration to crawl the target for (s, m, h, d) (default s)"),
		flagSet.EnumVarP(&options.KnownFiles, "known-files", "kf", goflags.EnumVariable(0), "enable crawling of known files (all,robotstxt,sitemapxml,git,dsstore,wellknown,llmstxt), a minimum depth of 3 is required to ensure all known files are properly crawled.", goflags.AllowdTypes{
			"":           goflags.EnumVariable(0),
			"all":        goflags.EnumVariable(1),
			"robotstxt":  goflags.EnumVariable(2),
			"sitemapxml": goflags.EnumVariable(3),
			"git":        goflags.EnumVariable(4),
			"wellknown":  goflags.EnumVariable(5),
			"dsstore":    goflags.EnumVariable(6),
			"llmstxt":    goflags.EnumVariable(7),
		}),
		flagSet.IntVarP(&options.BodyReadSize, "max-response-size", "mrs", defaultBodyReadSize, "maximum response size to read"),
		flagSet.IntVar(&options.Timeout, "timeout", 10, "time to wait for request in seconds; headless page timeout defaults to 10s, so slower pages may time out unless increased"),
		flagSet.IntVar(&options.TimeStable, "time-stable", 1, "time to wait until the page is stable in seconds"),
		flagSet.BoolVarP(&options.AutomaticFormFill, "automatic-form-fill", "aff", false, "enable automatic form filling (experimental)"),
		flagSet.BoolVarP(&options.AllowDestructiveActions, "allow-destructive-actions", "ada", false, "let headless crawling click and submit delete, pay, send and log out controls (skipped by default, the target urls are always loaded)"),
		flagSet.BoolVarP(&options.FormExtraction, "form-extraction", "fx", false, "extract form, input, textarea & select elements in jsonl output"),
		flagSet.IntVar(&options.Retries, "retry", 1, "number of times to retry the request"),
		flagSet.StringVar(&options.Proxy, "proxy", "", "http/socks5 proxy to use"),
		flagSet.BoolVarP(&options.TechDetect, "tech-detect", "td", false, "enable technology detection"),
		flagSet.StringSliceVarP(&options.CustomHeaders, "headers", "H", nil, "custom header/cookie to include in all http request in header:value format (file)", goflags.FileStringSliceOptions),
		flagSet.StringSliceVar(&options.HostHeaders, "host-header", nil, "custom header/cookie sent only to one exact host, in host=header:value format (file)", goflags.FileStringSliceOptions),
		flagSet.StringVar(&cfgFile, "config", "", "path to the katana configuration file"),
		flagSet.StringVarP(&options.FormConfig, "form-config", "fc", "", "path to custom form configuration file"),
		flagSet.StringVarP(&options.FieldConfig, "field-config", "flc", "", "path to custom field configuration file"),
		flagSet.StringVarP(&options.Strategy, "strategy", "s", "depth-first", "Visit strategy (depth-first, breadth-first, priority)"),
		flagSet.BoolVarP(&options.IgnoreQueryParams, "ignore-query-params", "iqp", false, "Ignore crawling same path with different query-param values"),
		flagSet.BoolVarP(&options.FilterSimilar, "filter-similar", "fsu", false, "filter crawling of similar looking URLs (e.g., /users/123 and /users/456)"),
		flagSet.IntVarP(&options.FilterSimilarThreshold, "filter-similar-threshold", "fst", 10, "number of distinct values before a path position is treated as parameter (default 10)"),
		flagSet.BoolVarP(&options.TlsImpersonate, "tls-impersonate", "tlsi", false, "enable experimental client hello (ja3) tls randomization"),
		flagSet.BoolVarP(&options.DisableRedirects, "disable-redirects", "dr", false, "disable following redirects (default false)"),
		flagSet.BoolVarP(&options.PathClimb, "path-climb", "pc", false, "enable path climb (auto crawl parent paths)"),
		flagSet.BoolVarP(&options.KnowledgeBase, "knowledge-base", "kb", false, "enable knowledge base classification"),
		flagSet.BoolVar(&options.Secrets, "kb-secrets", false, "enable secrets extractor in the knowledge base"),
		flagSet.BoolVar(&options.ValidateSecrets, "kb-validate-secrets", false, "validate detected secrets against their provider (sends live API calls)"),
		flagSet.BoolVar(&options.Endpoints, "kb-endpoints", false, "enable endpoints extractor (classifies REST/GraphQL/SOAP/XHR requests)"),
		flagSet.BoolVarP(&options.TagEndpoints, "tag-endpoints", "te", false, "tag endpoints by function in output (e.g. login, upload, graphql, idor-candidate; required for tags output unless -mt/-ft is set)"),
		flagSet.IntVarP(&options.MaxDomainPages, "max-domain-pages", "mdp", 0, "maximum number of pages to crawl per domain, counting each redirect followed during standard HTTP crawl requests (default unlimited)"),
		flagSet.IntVarP(&options.StalePages, "stale-pages", "sp", 0, "stop crawling after this many consecutive pages add no new path, parameter or form (standard and hybrid engines, default off)"),
	)

	// Debug group
	flagSet.CreateGroup("debug", "Debug",
		flagSet.BoolVarP(&options.HealthCheck, "hc", "health-check", false, "run diagnostic check up"),
		flagSet.StringVarP(&options.ErrorLogFile, "error-log", "elog", "", "file to write sent requests error log"),
		flagSet.BoolVar(&options.PprofServer, "pprof-server", false, "enable pprof server"),
		flagSet.BoolVar(&options.ShowStatistics, "stats", false, "display crawl statistics"),
		flagSet.IntVarP(&options.StatsInterval, "stats-interval", "si", 0, "number of seconds to wait between showing a statistics update (default 5)"),
	)

	// Headless group
	flagSet.CreateGroup("headless", "Headless",
		flagSet.BoolVarP(&options.Headless, "headless", "hl", false, "enable headless crawling (experimental)"),
		flagSet.BoolVar(&options.Interactive, "interactive", false, "explore clickable UI states with depth-first traversal (pure headless)"),
		flagSet.IntVar(&options.InteractionDepth, "interaction-depth", 4, "maximum number of consecutive UI clicks in interactive mode"),
		flagSet.StringVar(&options.InteractionSelector, "interaction-selector", "button, input[type=button], input[type=submit], a, [role=button], [role=link], [role=tab], [onclick]", "CSS selector for candidate elements in interactive mode"),
		flagSet.StringVar(&options.InteractionExclude, "interaction-exclude", "", "CSS selector for elements to skip in interactive mode"),
		flagSet.IntVar(&options.InteractionMaxStates, "interaction-max-states", 1000, "maximum unique UI states in interactive mode (0 = unlimited)"),
		flagSet.IntVar(&options.InteractionMaxActions, "interaction-max-actions", 10000, "maximum click attempts in interactive mode (0 = unlimited)"),
		flagSet.DurationVar(&options.InteractionSettle, "interaction-settle", 2*time.Second, "maximum wait for a UI change after each click"),
		flagSet.DurationVar(&options.InteractionDuration, "interaction-duration", 0, "maximum time spent on UI exploration before continuing ordinary headless crawl (0 = unlimited)"),
		flagSet.BoolVarP(&options.HeadlessHybrid, "hybrid", "hh", false, "enable headless hybrid crawling (experimental)"),
		flagSet.IntVarP(&options.BrowserAgents, "browser-agents", "ba", 1, "number of isolated chrome instances for hybrid crawling (max 8)"),
		flagSet.BoolVarP(&options.UseInstalledChrome, "system-chrome", "sc", false, "use local installed chrome browser instead of katana installed"),
		flagSet.BoolVarP(&options.ShowBrowser, "show-browser", "sb", false, "show the browser on the screen with headless mode"),
		flagSet.StringSliceVarP(&options.BlockResources, "block-resources", "bres", nil, "resource types the headless browser does not download (image, media, font)", goflags.CommaSeparatedStringSliceOptions),
		flagSet.StringSliceVarP(&options.HeadlessOptionalArguments, "headless-options", "ho", nil, "start headless chrome with additional options", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.BoolVarP(&options.HeadlessNoSandbox, "no-sandbox", "nos", false, "start headless chrome in --no-sandbox mode"),
		flagSet.StringVarP(&options.ChromeDataDir, "chrome-data-dir", "cdd", "", "path to store chrome browser data"),
		flagSet.StringVarP(&options.SystemChromePath, "system-chrome-path", "scp", "", "use specified chrome browser for headless crawling"),
		flagSet.BoolVarP(&options.HeadlessNoIncognito, "no-incognito", "noi", false, "start headless chrome without incognito mode"),
		flagSet.StringVarP(&options.ChromeWSUrl, "chrome-ws-url", "cwu", "", "use chrome browser instance launched elsewhere with the debugger listening at this URL"),
		flagSet.StringSliceVarP(&options.ChromeWSHeaders, "chrome-ws-header", "cwh", nil, "header to send when connecting to -cwu, in header:value format (file), e.g. Authorization: Bearer <token>", goflags.FileStringSliceOptions),
		flagSet.BoolVarP(&options.XhrExtraction, "xhr-extraction", "xhr", false, "extract xhr request url,method in jsonl output"),
		flagSet.IntVarP(&options.MaxFailureCount, "max-failure-count", "mfc", 10, "maximum number of consecutive action failures before stopping"),
		flagSet.BoolVarP(&options.EnableDiagnostics, "enable-diagnostics", "ed", false, "enable diagnostics"),
		flagSet.StringVarP(&options.PageLoadStrategy, "page-load-strategy", "pls", "heuristic", "page load strategy (heuristic, load, domcontentloaded, networkidle, none)"),
		flagSet.StringVarP(&options.CrawlStrategy, "crawl-strategy", "cstr", "", "crawl intensity preset for headless (fast, balanced, thorough)"),
		flagSet.IntVarP(&options.DOMWaitTime, "dom-wait-time", "dwt", 5, "time in seconds to wait after page load when using domcontentloaded strategy"),
		flagSet.IntVar(&options.MaxScrollSteps, "max-scroll-steps", 0, "maximum viewport scrolls to reveal lazy-loaded content (headless only)"),
		flagSet.IntVar(&options.LinkIdentityBudget, "link-identity-budget", 0, "maximum near-duplicate links (same element and target path shape, other query values or path IDs) to follow per page (headless only, 0 = off)"),
		flagSet.IntVar(&options.ExplosionBudget, "explosion-budget", 0, "maximum near-duplicate pages (similar DOM at other URLs) to explore links from (headless only, 0 = off)"),
		flagSet.IntVar(&options.ExplosionHamming, "explosion-hamming", 3, "maximum simhash distance for pages to count as near-duplicates with -explosion-budget"),
		flagSet.IntVar(&options.RewalkSample, "rewalk-sample", 0, "number of discovered paths to replay from a clean session after the crawl to detect state changes (headless only, 0 = off)"),
		flagSet.StringVarEnv(&options.CaptchaSolverProvider, "captcha-solver-provider", "csp", "", "CAPTCHA_SOLVER_PROVIDER", "captcha solver provider (e.g. capsolver)"),
		flagSet.StringVarP(&options.CaptchaSolverAPIKey, "captcha-solver-key", "csk", "", "captcha solver provider api key (env CAPTCHA_SOLVER_KEY)"),
		flagSet.StringVarP(&options.AuthCredentials, "auto-login", "al", "", "automatic login with username:password (headless only) (env AUTH_CREDENTIALS)"),
		flagSet.StringVarP(&options.RecordedFlow, "recorded-flow", "rf", "", "chrome DevTools Recorder JSON (or explicit steps) to replay before crawl (headless only)"),
		flagSet.StringSliceVarP(&options.HeadlessAgents, "headless-agent", "ha", nil, "identity to crawl as, anon or username:password; repeat to crawl as several at once (headless only)", goflags.StringSliceOptions),
	)

	// AI group
	flagSet.CreateGroup("ai", "AI",
		flagSet.StringVarP(&options.AIProvider, "ai-provider", "aip", "openai", "ai provider for crawl decisions (openai, jev)"),
		flagSet.StringVarEnv(&options.AIURL, "ai-url", "", "", "AI_URL", "openai compatible api url for crawl decisions (e.g. http://127.0.0.1:11434/v1), optional for jev"),
		flagSet.StringVarEnv(&options.AIModel, "ai-model", "", "", "AI_MODEL", "model to use with -ai-url (jev default jev-latest)"),
		flagSet.StringVar(&options.AIAPIKey, "ai-key", "", "api key for the ai provider (env AI_API_KEY, TYPESAFE_API_KEY for jev)"),
		flagSet.StringVar(&options.AIRecord, "ai-record", "", "file to record ai answers to, reused on later runs"),
		flagSet.StringVar(&options.AIReplay, "ai-replay", "", "file to replay recorded ai answers from, without calling the api"),
		flagSet.IntVar(&options.AIMaxCalls, "ai-max-calls", 100, "maximum ai api calls per crawl (0 = unlimited)"),
	)

	// Scope group
	flagSet.CreateGroup("scope", "Scope",
		flagSet.StringSliceVarP(&options.Scope, "crawl-scope", "cs", nil, "in scope url regex to be followed by crawler", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.StringSliceVarP(&options.OutOfScope, "crawl-out-scope", "cos", nil, "out of scope url regex to be excluded by crawler", goflags.FileCommaSeparatedStringSliceOptions),
		flagSet.StringVarP(&options.FieldScope, "field-scope", "fs", "rdn", "pre-defined scope field (dn,rdn,fqdn) or custom regex (e.g., '(company-staging.io|company.com)')"),
		flagSet.BoolVarP(&options.NoScope, "no-scope", "ns", false, "disables host based default scope"),
		flagSet.BoolVarP(&options.DisplayOutScope, "display-out-scope", "do", false, "display external endpoint from scoped crawling"),
	)

	availableFields := strings.Join(output.FieldNames, ",")
	flagSet.CreateGroup("filter", "Filter",
		flagSet.StringSliceVarP(&options.OutputMatchRegex, "match-regex", "mr", nil, "regex or list of regex to match on output url (cli, file)", goflags.FileStringSliceOptions),
		flagSet.StringSliceVarP(&options.OutputFilterRegex, "filter-regex", "fr", nil, "regex or list of regex to filter on output url (cli, file)", goflags.FileStringSliceOptions),
		flagSet.StringVarP(&options.Fields, "field", "f", "", fmt.Sprintf("field to display in output (%s) (Deprecated: use -output-template instead)", availableFields)),
		flagSet.StringVarP(&options.StoreFields, "store-field", "sf", "", fmt.Sprintf("field to store in per-host output (%s)", availableFields)),
		flagSet.StringSliceVarP(&options.ExtensionsMatch, "extension-match", "em", nil, "match output for given extension (eg, -em php,html,js,none)", goflags.CommaSeparatedStringSliceOptions),
		flagSet.StringSliceVarP(&options.ExtensionFilter, "extension-filter", "ef", nil, "filter output for given extension (eg, -ef png,css)", goflags.CommaSeparatedStringSliceOptions),
		flagSet.BoolVarP(&options.NoDefaultExtFilter, "no-default-ext-filter", "ndef", false, "remove default extensions from the filter list"),
		flagSet.StringVarP(&options.OutputMatchCondition, "match-condition", "mdc", "", "match response with dsl based condition"),
		flagSet.StringVarP(&options.OutputFilterCondition, "filter-condition", "fdc", "", "filter response with dsl based condition"),
		flagSet.BoolVarP(&options.DisableUniqueFilter, "disable-unique-filter", "duf", false, "disable duplicate content filtering"),
		flagSet.BoolVarP(&options.PageContentSimilar, "page-content-similar", "pcs", false, "enable page content similarity filtering (after exact content dedup)"),
		flagSet.BoolVarP(&options.SimilarityDeduplication, "similarity-deduplication", "sdd", false, "alias for -pcs (page content similarity)"),
		flagSet.StringVarP(&options.PageContentSimilarMode, "page-content-similar-mode", "pcsm", "simhash", "similarity mode: simhash, tfidf, or bm25"),
		flagSet.IntVarP(&options.PageContentSimilarDistance, "page-content-similar-distance", "pcsd", 3, "simhash max hamming distance (default 3)"),
		flagSet.StringVarP(&options.PageContentSimilarThresholdStr, "page-content-similar-threshold", "pcst", "0.85", "tfidf/bm25 min score 0-1 (default 0.85)"),
		flagSet.IntVarP(&options.PageContentSimilarBudget, "page-content-similar-budget", "pcsn", 1, "pages to fully process per similarity cluster (default 1)"),
		flagSet.StringSliceVarP(&options.FilterPageType, "filter-page-type", "fpt", nil, "filter response with page type (e.g. error,captcha,parked)", goflags.CommaSeparatedStringSliceOptions),
		flagSet.StringSliceVarP(&options.MatchTags, "match-tag", "mt", nil, "match results with endpoint function tag (e.g. login,upload,graphql,idor-candidate)", goflags.CommaSeparatedStringSliceOptions),
		flagSet.StringSliceVarP(&options.FilterTags, "filter-tag", "ft", nil, "filter out results with endpoint function tag (e.g. login,upload)", goflags.CommaSeparatedStringSliceOptions),
	)

	// Rate-Limit group
	flagSet.CreateGroup("ratelimit", "Rate-Limit",
		flagSet.IntVarP(&options.Concurrency, "concurrency", "c", 10, "number of concurrent fetchers to use"),
		flagSet.IntVarP(&options.Parallelism, "parallelism", "p", 10, "number of concurrent inputs to process"),
		flagSet.IntVarP(&options.Delay, "delay", "rd", 0, "request delay between each request in seconds"),
		flagSet.IntVarP(&options.RateLimit, "rate-limit", "rl", 150, "maximum requests to send per second"),
		flagSet.IntVarP(&options.RateLimitMinute, "rate-limit-minute", "rlm", 0, "maximum number of requests to send per minute"),
		flagSet.IntVarP(&options.HostRateLimit, "host-rate-limit", "hrl", 0, "maximum requests to send per second per host"),
		flagSet.IntVarP(&options.HostRateLimitMinute, "host-rate-limit-minute", "hrlm", 0, "maximum number of requests to send per minute per host"),
	)

	// Update group
	flagSet.CreateGroup("update", "Update",
		flagSet.CallbackVarP(runner.GetUpdateCallback(), "update", "up", "update katana to latest version"),
		flagSet.BoolVarP(&options.DisableUpdateCheck, "disable-update-check", "duc", false, "disable automatic katana update check"),
	)

	// Output group
	flagSet.CreateGroup("output", "Output",
		flagSet.StringVarP(&options.OutputFile, "output", "o", "", "file to write output to"),
		flagSet.StringVarP(&options.OutputTemplate, "output-template", "ot", "", "custom output template"),
		flagSet.BoolVarP(&options.StoreResponse, "store-response", "sr", false, "store http requests/responses"),
		flagSet.StringVarP(&options.StoreResponseDir, "store-response-dir", "srd", "", "store http requests/responses to custom directory"),
		flagSet.BoolVarP(&options.NoClobber, "no-clobber", "ncb", false, "do not overwrite output file"),
		flagSet.StringVarP(&options.StoreFieldDir, "store-field-dir", "sfd", "", "store per-host field to custom directory"),
		flagSet.BoolVarP(&options.OmitRaw, "omit-raw", "or", false, "omit raw requests/responses from jsonl output"),
		flagSet.BoolVarP(&options.OmitBody, "omit-body", "ob", false, "omit response body from jsonl output"),
		flagSet.StringVar(&options.HARFile, "har", "", "write requests and responses to a HAR file (credentials redacted)"),
		flagSet.BoolVarP(&options.ListOutputFields, "list-output-fields", "lof", false, "list of fields to output in jsonl format"),
		flagSet.StringSliceVarP(&options.ExcludeOutputFields, "exclude-output-fields", "eof", nil, "exclude fields from jsonl output", goflags.CommaSeparatedStringSliceOptions),
		flagSet.BoolVarP(&options.JSON, "jsonl", "j", false, "write output in jsonl format"),
		flagSet.BoolVarP(&options.NoColors, "no-color", "nc", false, "disable output content coloring (ANSI escape codes)"),
		flagSet.BoolVar(&options.Silent, "silent", false, "display output only"),
		flagSet.BoolVarP(&options.Verbose, "verbose", "v", false, "display verbose output"),
		flagSet.BoolVar(&options.Debug, "debug", false, "display debug output"),
		flagSet.BoolVar(&options.Version, "version", false, "display project version"),
	)

	if err := flagSet.Parse(); err != nil {
		return nil, errkit.Wrap(err, "could not parse flags")
	}

	if cfgFile != "" {
		if err := flagSet.MergeConfigFile(cfgFile); err != nil {
			return nil, errkit.Wrap(err, "could not read config file")
		}
	}

	explicitFlags := make(map[string]bool)
	if defaultCfg, err := flagSet.GetConfigFilePath(); err == nil {
		collectConfigExplicitFlags(explicitFlags, defaultCfg)
	}
	if cfgFile != "" {
		collectConfigExplicitFlags(explicitFlags, cfgFile)
	}
	flagSet.CommandLine.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})
	options.ExplicitFlags = explicitFlags

	// secrets come from the env after parsing, as flag defaults they would show in -h and the generated config file
	if options.CaptchaSolverAPIKey == "" {
		options.CaptchaSolverAPIKey = os.Getenv("CAPTCHA_SOLVER_KEY")
	}
	if options.AuthCredentials == "" {
		options.AuthCredentials = os.Getenv("AUTH_CREDENTIALS")
	}

	cleanupOldResumeFiles()
	return flagSet, nil
}

// collectConfigExplicitFlags records non-null YAML keys from config files so
// presets like -crawl-strategy preserve config-file settings just like CLI flags.
func collectConfigExplicitFlags(explicit map[string]bool, paths ...string) {
	for _, p := range paths {
		if p == "" {
			continue
		}
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var raw map[string]any
		if err := yaml.Unmarshal(data, &raw); err != nil {
			continue
		}
		for k, v := range raw {
			if v != nil {
				explicit[k] = true
			}
		}
	}
}

func init() {
	// show detailed stacktrace in debug mode
	if os.Getenv("DEBUG") == "true" {
		errkit.EnableTrace = true
	}
}

func defaultResumeFilename() string {
	homedir, err := os.UserHomeDir()
	handleError("could not get home directory", err)
	configDir := filepath.Join(homedir, ".config", "katana")
	return filepath.Join(configDir, fmt.Sprintf("resume-%s.cfg", xid.New().String()))
}

// crawlState says whether the crawl is running, was interrupted by a signal
// that saves a checkpoint, or completed. saveDone is closed once that save has
// finished, and saveExitCode is the status it produced.
const (
	crawlRunning int32 = iota
	crawlInterrupted
	crawlCompleted
)

var (
	crawlState   atomic.Int32
	saveExitCode atomic.Int32
	saveDone     = make(chan struct{})
)

func setupCloseHandler(runner *runner.Runner, resumeFilename string) {
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt, syscall.SIGTERM)
		for range c {
			// One save. The next Ctrl+C falls through to the default handler and
			// ends the process at once, which is safe because the checkpoint is
			// replaced atomically: it is either the previous one or the new one.
			signal.Stop(c)
			if !crawlState.CompareAndSwap(crawlRunning, crawlInterrupted) {
				// the crawl completed and main is removing its checkpoint
				continue
			}

			gologger.DefaultLogger.Info().Msg("- Ctrl+C pressed in Terminal")
			// describe the crawl before closing the runner releases it
			gologger.Info().Msgf("Creating resume file: %s\n", resumeFilename)
			err := runner.SaveState(resumeFilename)
			exitCode := 0
			if err != nil {
				// the crawl cannot be continued from this run, so the exit status
				// says so rather than reporting a clean stop
				gologger.Error().Msgf("Couldn't create resume file: %s\n", err)
				exitCode = 1
			}

			if err := runner.Close(); err != nil {
				gologger.Warning().Msgf("Failed to close runner on exit: %v", err)
			}

			saveExitCode.Store(int32(exitCode))
			close(saveDone)
			os.Exit(exitCode)
		}
	}()
}

func cleanupOldResumeFiles() {
	homedir, err := os.UserHomeDir()
	handleError("could not get home directory", err)
	root := filepath.Join(homedir, ".config", "katana")
	filter := fileutil.FileFilters{
		OlderThan: 24 * time.Hour * 10, // cleanup on the 10th day
		Prefix:    "resume-",
	}
	_ = fileutil.DeleteFilesOlderThan(root, filter)
}

func handleError(message string, err error) {
	if err != nil {
		gologger.Fatal().Msgf("%s: %s\n", message, err)
	}
}
