package types

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/user"
	"regexp"
	"strings"
	"time"

	"github.com/happyhackingspace/dit"
	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/decider"
	"github.com/projectdiscovery/katana/pkg/engine/parser"
	"github.com/projectdiscovery/katana/pkg/knowledgebase"
	"github.com/projectdiscovery/katana/pkg/knowledgebase/extractors/endpoints"
	"github.com/projectdiscovery/katana/pkg/knowledgebase/extractors/secrets"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/similarity"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/projectdiscovery/katana/pkg/utils/filters"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/utils/errkit"
	urlutil "github.com/projectdiscovery/utils/url"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"
)

// CrawlerOptions contains helper utilities for the crawler
type CrawlerOptions struct {
	// OutputWriter is the interface for writing output
	OutputWriter output.Writer
	// RateLimit is the global per-second rate limiter (used when -rl is set)
	RateLimit *ratelimit.Limiter
	// RateLimitMinute is the global per-minute rate limiter (used when -rlm is
	// set); it bounds dispatch together with RateLimit, not instead of it
	RateLimitMinute *ratelimit.Limiter
	// HostRateLimit is the per-host rate limiter (used when -hrl is set, replaces
	// the global limits unless -rl or -rlm is set as well)
	HostRateLimit *ratelimit.AutoLimiter
	// Parser is a mechanism for extracting new URLS from responses
	Parser *parser.Parser
	// Options contains the user specified configuration options
	Options *Options
	// ExtensionsValidator is a validator for file extensions
	ExtensionsValidator *extensions.Validator
	// UniqueFilter is a filter for deduplication of unique items
	UniqueFilter filters.Filter
	// ContentSimilarity is an optional Layer-2 page content similarity index
	ContentSimilarity *similarity.Index
	// ScopeManager is a manager for validating crawling scope
	ScopeManager *scope.Manager
	// NetworkPolicy is the -exclude policy. It is checked for every discovered
	// URL, not only for the seed targets, so a host the user excluded is never
	// requested.
	NetworkPolicy *networkpolicy.NetworkPolicy
	// Dialer is instance of the dialer for global crawler
	Dialer *fastdialer.Dialer
	// Wappalyzer instance for technologies detection
	Wappalyzer *wappalyzer.Wappalyze
	// DitClassifier instance for knowledge base classification
	DitClassifier *dit.Classifier
	// Extractors is the chain of knowledgebase.Extractor implementations whose
	// outputs are merged into the response KnowledgeBase map by BuildKnowledgeBase.
	Extractors []knowledgebase.Extractor
	// Decider answers typed crawl questions when -ai-url or -ai-replay is set
	Decider *decider.Cache

	// Optional structured logger for headless crawler
	Logger *slog.Logger
	// ChromeUser is the user to use for chrome
	ChromeUser *user.User
}

// NewCrawlerOptions creates a new crawler options structure
// from user specified options.
func NewCrawlerOptions(options *Options) (*CrawlerOptions, error) {
	options.ConfigureOutput()
	extensionsValidator := extensions.NewValidator(options.ExtensionsMatch, options.ExtensionFilter, options.NoDefaultExtFilter)

	if err := options.ValidateAIProvider(); err != nil {
		return nil, err
	}
	var aiDecider *decider.Cache
	if options.AILive() || options.AIReplay != "" {
		d, err := newDecider(options)
		if err != nil {
			return nil, errkit.Wrap(err, "could not init ai decider")
		}
		aiDecider = d
	}

	parserOptions := &parser.Options{
		AutomaticFormFill:       options.AutomaticFormFill,
		FormDecider:             formDecider(aiDecider),
		ScrapeJSLuiceResponses:  options.ScrapeJSLuiceResponses,
		ScrapeJSResponses:       options.ScrapeJSResponses,
		DisableRedirects:        options.DisableRedirects,
		AllowDestructiveActions: options.AllowDestructiveActions,
		NavigationOnly:          options.HeadlessHybrid,
	}

	responseParser := parser.NewResponseParser()
	responseParser.InitWithOptions(parserOptions)

	dialerOpts := fastdialer.DefaultOptions
	if len(options.Resolvers) > 0 {
		dialerOpts.BaseResolvers = options.Resolvers
	}

	fastdialerInstance, err := fastdialer.NewDialer(dialerOpts)
	if err != nil {
		return nil, err
	}
	scopeManager, err := scope.NewManager(options.Scope, options.OutOfScope, options.FieldScope, options.NoScope)
	if err != nil {
		return nil, errkit.Wrap(err, "could not create scope manager")
	}
	itemFilter, err := filters.NewSimple()
	if err != nil {
		return nil, errkit.Wrap(err, "could not create filter")
	}

	var contentSimilarity *similarity.Index
	if options.ContentSimilarityEnabled() {
		mode := options.PageContentSimilarMode
		if mode == "" {
			mode = string(similarity.DefaultMode)
		}
		contentSimilarity, err = similarity.New(similarity.Config{
			Mode:            similarity.Mode(mode),
			HammingDistance: options.PageContentSimilarDistance,
			ScoreThreshold:  options.PageContentSimilarThreshold(),
			Budget:          options.PageContentSimilarBudget,
		})
		if err != nil {
			return nil, errkit.Wrap(err, "could not create content similarity index")
		}
	}

	outputOptions := output.Options{
		Colors:                !options.NoColors,
		JSON:                  options.JSON,
		Verbose:               options.Verbose,
		StoreResponse:         options.StoreResponse,
		OutputFile:            options.OutputFile,
		Fields:                options.Fields,
		StoreFields:           options.StoreFields,
		StoreResponseDir:      options.StoreResponseDir,
		NoClobber:             options.NoClobber,
		StoreFieldDir:         options.StoreFieldDir,
		OmitRaw:               options.OmitRaw,
		OmitBody:              options.OmitBody,
		FieldConfig:           options.FieldConfig,
		ErrorLogFile:          options.ErrorLogFile,
		HARFile:               options.HARFile,
		MatchRegex:            options.MatchRegex,
		FilterRegex:           options.FilterRegex,
		ExtensionValidator:    extensionsValidator,
		OutputTemplate:        options.OutputTemplate,
		OutputMatchCondition:  options.OutputMatchCondition,
		OutputFilterCondition: options.OutputFilterCondition,
		ExcludeOutputFields:   options.ExcludeOutputFields,
		FilterPageType:        options.FilterPageType,
		TagEndpoints:          options.TagEndpoints || len(options.MatchTags) > 0 || len(options.FilterTags) > 0,
		MatchTags:             options.MatchTags,
		FilterTags:            options.FilterTags,
	}

	for _, mr := range options.OutputMatchRegex {
		cr, err := regexp.Compile(mr)
		if err != nil {
			return nil, errkit.Wrap(err, "Invalid value for match regex option")
		}
		outputOptions.MatchRegex = append(outputOptions.MatchRegex, cr)
	}
	for _, fr := range options.OutputFilterRegex {
		cr, err := regexp.Compile(fr)
		if err != nil {
			return nil, errkit.Wrap(err, "Invalid value for filter regex option")
		}
		outputOptions.FilterRegex = append(outputOptions.FilterRegex, cr)
	}

	outputWriter, err := output.New(outputOptions)
	if err != nil {
		return nil, errkit.Wrap(err, "could not create output writer")
	}

	crawlerOptions := &CrawlerOptions{
		Decider:             aiDecider,
		ExtensionsValidator: extensionsValidator,
		Parser:              responseParser,
		ScopeManager:        scopeManager,
		UniqueFilter:        itemFilter,
		ContentSimilarity:   contentSimilarity,
		Options:             options,
		Dialer:              fastdialerInstance,
		OutputWriter:        outputWriter,
	}

	ctx := options.Context
	if ctx == nil {
		ctx = context.Background()
	}
	if options.HostRateLimit > 0 {
		crawlerOptions.HostRateLimit = ratelimit.NewAutoLimiter(ctx, ratelimit.WithMaxCount(uint(options.HostRateLimit)), ratelimit.WithDuration(time.Second))
	} else if options.HostRateLimitMinute > 0 {
		crawlerOptions.HostRateLimit = ratelimit.NewAutoLimiter(ctx, ratelimit.WithMaxCount(uint(options.HostRateLimitMinute)), ratelimit.WithDuration(time.Minute))
	}
	// A per-host limit replaces the global one, as the README documents, so the
	// global limiter is only added on top when the user asked for one too.
	// -rate-limit defaults to 150, so its value alone cannot tell.
	if !hostLimited(options) || globalLimitAsked(options) {
		// each window bounds dispatch on its own: -rl 1 -rlm 30 must not allow
		// a burst of 30 in the first second
		if options.RateLimit > 0 {
			crawlerOptions.RateLimit = ratelimit.New(ctx, uint(options.RateLimit), time.Second)
		}
		if options.RateLimitMinute > 0 {
			crawlerOptions.RateLimitMinute = ratelimit.New(ctx, uint(options.RateLimitMinute), time.Minute)
		}
	}

	if options.TechDetect {
		wappalyze, err := wappalyzer.New()
		if err != nil {
			return nil, err
		}
		crawlerOptions.Wappalyzer = wappalyze
	}

	if len(options.MatchTags) > 0 || len(options.FilterTags) > 0 {
		options.TagEndpoints = true
	}
	if len(options.FilterPageType) > 0 || options.AuthCredentials != "" || hasCredentialedAgent(options.HeadlessAgents) {
		options.KnowledgeBase = true
	}
	if options.KnowledgeBase {
		classifier, err := newDitClassifier()
		if err != nil {
			return nil, errkit.Wrap(err, "could not init dit classifier")
		}
		crawlerOptions.DitClassifier = classifier
	}

	if options.Secrets {
		secretsExtractor, err := secrets.New(secrets.Config{Validate: options.ValidateSecrets})
		if err != nil {
			return nil, errkit.Wrap(err, "could not init secrets extractor")
		}
		crawlerOptions.Extractors = append(crawlerOptions.Extractors, secretsExtractor)
	}

	if options.Endpoints {
		crawlerOptions.Extractors = append(crawlerOptions.Extractors, endpoints.New())
	}

	// Only 0 means "unset, use the default"; a negative value explicitly
	// DISABLES the onclick-click simulation. Treating <= 0 as unset left no way
	// to turn the feature off, since 0 was indistinguishable from unset.
	if options.MaxOnclickLinks == 0 {
		options.MaxOnclickLinks = 10
	}

	return crawlerOptions, nil
}

// Close closes the crawler options resources
func (c *CrawlerOptions) Close() error {
	if c.RateLimit != nil {
		c.RateLimit.Stop()
	}
	if c.RateLimitMinute != nil {
		c.RateLimitMinute.Stop()
	}
	if c.HostRateLimit != nil {
		c.HostRateLimit.Stop()
	}
	if c.Dialer != nil {
		c.Dialer.Close()
	}
	for _, e := range c.Extractors {
		if closer, ok := e.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}
	if c.Decider != nil {
		if err := c.Decider.Close(); err != nil {
			gologger.Warning().Msgf("could not save ai answers: %s", err)
		}
	}
	c.UniqueFilter.Close()
	if c.ContentSimilarity != nil {
		c.ContentSimilarity.Close()
	}
	return c.OutputWriter.Close()
}

func (c *CrawlerOptions) ValidatePath(path string) bool {
	if c.ExtensionsValidator != nil {
		return c.ExtensionsValidator.ValidatePath(path)
	}
	return true
}

// ValidateCrawlPath reports whether a URL may be requested while crawling. The
// -em list limits the output, not the crawl (see Validator.ValidateCrawlPath).
func (c *CrawlerOptions) ValidateCrawlPath(path string) bool {
	if c.ExtensionsValidator != nil {
		return c.ExtensionsValidator.ValidateCrawlPath(path)
	}
	return true
}

// ValidateSourceMapPath is ValidateCrawlPath for a source map that a script names.
func (c *CrawlerOptions) ValidateSourceMapPath(path string) bool {
	if c.ExtensionsValidator != nil {
		return c.ExtensionsValidator.ValidateSourceMapPath(path)
	}
	return true
}

// BuildKnowledgeBase assembles the response KnowledgeBase map by merging
// output from the dit page-type classifier (when enabled) with each registered
// Extractor. Returns nil when no producer is configured or none produced output.
//
// body is the fully drained response body (resp.Body has already been
// consumed by the caller). req and resp are forwarded to extractors that
// classify by request shape (endpoints, headers_audit, etc.); body-only
// extractors ignore them. Extractors MUST treat req/resp as read-only.
func (c *CrawlerOptions) BuildKnowledgeBase(body string, req *http.Request, resp *http.Response) map[string]any {
	if c.DitClassifier == nil && len(c.Extractors) == 0 {
		return nil
	}
	kb := map[string]any{}
	if c.DitClassifier != nil {
		if result, err := c.DitClassifier.ExtractPageType(body); err == nil {
			kb["PageType"] = result.Type
			if len(result.Forms) > 0 {
				kb["Forms"] = result.Forms
			}
		}
	}
	for _, e := range c.Extractors {
		if out := e.Extract(body, req, resp); out != nil {
			kb[e.Name()] = out
		}
	}
	if len(kb) == 0 {
		return nil
	}
	return kb
}

// ValidateScope validates scope for an AbsURL
func (c *CrawlerOptions) ValidateScope(absURL, rootHostname string) (bool, error) {
	parsed, err := urlutil.Parse(absURL)
	if err != nil {
		return false, err
	}
	if c.ScopeManager != nil {
		return c.ScopeManager.Validate(parsed.URL, rootHostname)
	}
	return true, nil
}

func newDecider(options *Options) (*decider.Cache, error) {
	if options.AIReplay != "" {
		return decider.NewCache(nil, options.AIReplay, true, 0)
	}
	apiKey := options.AIAPIKey
	var provider decider.Decider
	if options.AIProvider == "jev" {
		// AI_API_KEY usually holds an OpenAI key, which must not reach TypeSafe
		if apiKey == "" {
			apiKey = os.Getenv("TYPESAFE_API_KEY")
		}
		if apiKey == "" && options.AIURL == "" {
			return nil, errkit.New("-ai-provider jev requires -ai-key or TYPESAFE_API_KEY")
		}
		provider = decider.NewJev(options.AIURL, options.AIModel, apiKey, time.Minute)
	} else {
		if apiKey == "" {
			apiKey = os.Getenv("AI_API_KEY")
		}
		// local reasoning models can take a minute to load and answer
		provider = decider.NewOpenAI(options.AIURL, options.AIModel, apiKey, 2*time.Minute)
	}
	return decider.NewCache(provider, options.AIRecord, false, options.AIMaxCalls)
}

// FormDecider returns the decider for form fields, or nil when ai is off.
func (c *CrawlerOptions) FormDecider() decider.Decider {
	return formDecider(c.Decider)
}

// formDecider keeps a nil cache from becoming a non-nil interface.
func formDecider(c *decider.Cache) decider.Decider {
	if c == nil {
		return nil
	}
	return c
}

// hasCredentialedAgent reports whether any -headless-agent logs in with
// username:password. Anonymous identities have nothing to log in with, so they
// do not need the classifier.
func hasCredentialedAgent(agents []string) bool {
	for _, agent := range agents {
		if value := strings.TrimSpace(agent); value != "" && value != "anon" {
			return true
		}
	}
	return false
}

// hostLimited reports whether a per-host rate limit is configured.
func hostLimited(options *Options) bool {
	return options.HostRateLimit > 0 || options.HostRateLimitMinute > 0
}

// globalLimitAsked reports whether the user asked for a global rate limit. The
// CLI records the flags it was given in ExplicitFlags, and -rate-limit has a
// default of 150, so the value alone does not say whether it was asked for.
// Options built without that information count a non-zero limit as asked for.
func globalLimitAsked(options *Options) bool {
	if options.RateLimitMinute > 0 {
		return true
	}
	if options.ExplicitFlags == nil {
		return options.RateLimit > 0
	}
	return flagExplicit(options.ExplicitFlags, "rate-limit", "rl")
}
