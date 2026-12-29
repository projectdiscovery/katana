package runner

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/katana/pkg/engine/headless/auth"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser/blocker"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	"gopkg.in/yaml.v3"
)

// validateOptions validates the provided options for crawler
func validateOptions(options *types.Options) error {
	if options.Interactive {
		if options.HeadlessHybrid {
			return errkit.New("interactive mode requires pure headless mode; -hh is not supported")
		}
		options.Headless = true
		if options.InteractionDepth < 1 || options.InteractionMaxStates < 0 || options.InteractionMaxActions < 0 || options.InteractionSettle < 0 || options.InteractionDuration < 0 {
			return errkit.New("invalid interactive limits: depth must be positive and other limits non-negative")
		}
	}
	if options.MaxDepth <= 0 && options.CrawlDuration.Seconds() <= 0 {
		return errkit.New("either max-depth or crawl-duration must be specified")
	}
	if len(options.URLs) == 0 && !fileutil.HasStdin() {
		return errkit.New("no inputs specified for crawler")
	}

	// Disabling automatic form fill (-aff) for headless navigation due to incorrect implementation.
	// Form filling should be handled via headless actions within the page context
	if options.HeadlessHybrid && options.AutomaticFormFill {
		options.AutomaticFormFill = false
		gologger.Info().Msgf("Automatic form fill (-aff) has been disabled for headless navigation.")
	}

	// Disallow ambiguous engine selection
	if options.Headless && options.HeadlessHybrid {
		return errkit.New("flags -hl (headless) and -hh (hybrid) are mutually exclusive")
	}
	if err := options.ValidateAIProvider(); err != nil {
		return err
	}
	if options.AIProvider != "jev" && options.AIURL != "" && options.AIModel == "" {
		return errkit.New("-ai-url requires -ai-model")
	}
	if options.AIReplay != "" && (options.AILive() || options.AIRecord != "") {
		return errkit.New("-ai-replay cannot be combined with a live provider or -ai-record")
	}
	if options.AIRecord != "" && !options.AILive() {
		return errkit.New("-ai-record requires -ai-url or -ai-provider jev")
	}
	if options.MaxScrollSteps < 0 {
		return errkit.New("max-scroll-steps cannot be negative")
	}
	// A negative size is not a smaller limit, it is a size no reader can use:
	// the standard engine reads nothing while CapResponseBody leaves the body
	// whole for the browser engines, so the run would report one thing and do
	// another. Zero does mean "read no body" everywhere, and that is kept.
	if options.BodyReadSize < 0 {
		return errkit.New("max-response-size cannot be negative, use 0 to read no body")
	}
	// A limit reader of zero bytes reads nothing, so the run keeps the value and
	// says what it will do. The browser engines still parse the page they hold,
	// so the notice is about the body and not about the links.
	if options.BodyReadSize == 0 {
		// Info, not Warning: a run without -v or -debug logs up to Info, and a
		// notice the default level drops would leave the empty crawl unexplained.
		// The wording stays with what the engines do: the standard engine reads no
		// page body and finds no link in it, and the browser engines still parse
		// the page they hold and only leave the body out of the result.
		gologger.Info().Msgf("max response size is zero: the standard engine reads no page body and finds no link in it, and the browser engines report no body although they still parse the page they loaded")
	}

	// Warn if -headless or -hh is used with -cwu (Chrome WebSocket URL)
	// The ChromeWSUrl takes precedence and pure headless engine will be used
	if options.Headless && options.ChromeWSUrl != "" {
		gologger.Warning().Msgf("Using -cwu with existing browser session. The -headless flag is redundant.")
		gologger.Info().Msgf("Connecting to Chrome at: %s", options.ChromeWSUrl)
	} else if options.HeadlessHybrid && options.ChromeWSUrl != "" {
		gologger.Warning().Msgf("Using -cwu forces pure headless engine. The -hh (hybrid) flag will be ignored.")
		gologger.Info().Msgf("Connecting to Chrome at: %s (using pure headless engine)", options.ChromeWSUrl)
	} else if options.ChromeWSUrl != "" {
		gologger.Info().Msgf("Connecting to Chrome at: %s (using pure headless engine)", options.ChromeWSUrl)
	}

	if len(options.ChromeWSHeaders) > 0 {
		if options.ChromeWSUrl == "" {
			return errkit.New("-chrome-ws-header requires -chrome-ws-url")
		}
		if _, err := browser.ParseChromeWSHeaders(options.ChromeWSHeaders); err != nil {
			return errkit.Wrap(err, "invalid -chrome-ws-header")
		}
	}

	if options.AuthCredentials != "" {
		if !strings.Contains(options.AuthCredentials, ":") {
			return errkit.New("auth credentials must be in username:password format")
		}
		if !options.Headless && !options.HeadlessHybrid {
			options.Headless = true
			gologger.Info().Msgf("Headless mode enabled automatically for authenticated crawling.")
		}
	}

	if options.RecordedFlow != "" {
		if !fileutil.FileExists(options.RecordedFlow) {
			return errkit.New("recorded flow file does not exist")
		}
		// Recorded flows replay against the pure headless engine only.
		if options.HeadlessHybrid {
			options.HeadlessHybrid = false
			gologger.Warning().Msgf("Recorded flow (-rf) requires pure headless mode; disabling -hh.")
		}
		if !options.Headless {
			options.Headless = true
			gologger.Info().Msgf("Headless mode enabled automatically for recorded flow.")
		}

		username, password := "", ""
		if options.AuthCredentials != "" {
			parts := strings.SplitN(options.AuthCredentials, ":", 2)
			username = parts[0]
			if len(parts) > 1 {
				password = parts[1]
			}
		}
		steps, err := auth.StepsFromFile(options.RecordedFlow, username, password)
		if err != nil {
			return errkit.Wrap(err, "invalid recorded flow")
		}
		if auth.NeedsCredentials(steps) && options.AuthCredentials == "" {
			return errkit.New("recorded flow requires -auto-login username:password for credential placeholders")
		}
		replaySteps, loginURL := auth.StepsAfterFirstNavigateURL(steps)
		if loginURL == "" {
			return errkit.New("recorded flow requires an absolute http(s) navigate step")
		}
		if len(replaySteps) == 0 {
			return errkit.New("recorded flow requires at least one action after its navigate step")
		}
	}

	// Checked after -al and -rf, which enable pure headless mode themselves.
	if options.MaxScrollSteps > 0 && !options.Headless && options.ChromeWSUrl == "" {
		return errkit.New("headless (-hl) mode is required if -max-scroll-steps is set")
	}
	// -cwu selects the pure headless engine too, whatever else is set
	if options.StalePages > 0 && (options.Headless || options.ChromeWSUrl != "") {
		return errkit.New("-stale-pages is not supported by headless (-hl, -cwu) mode, use the standard or hybrid (-hh) engine")
	}

	// Overlay -crawl-strategy after headless mode is resolved (-al and -rf may enable it).
	if err := types.ApplyCrawlStrategy(options); err != nil {
		return err
	}

	// Validate page load strategy (after crawl-strategy may have set it)
	if options.PageLoadStrategy != "" {
		validStrategies := []string{"heuristic", "load", "domcontentloaded", "networkidle", "none"}
		if !slices.Contains(validStrategies, options.PageLoadStrategy) {
			return errkit.New("invalid page-load-strategy: must be one of (heuristic, load, domcontentloaded, networkidle, none)")
		}
	} else {
		// Default to heuristic
		options.PageLoadStrategy = "heuristic"
	}

	if (options.HeadlessOptionalArguments != nil || options.HeadlessNoSandbox || options.SystemChromePath != "" || options.UseInstalledChrome) &&
		!options.Headless && !options.HeadlessHybrid {
		return errkit.New("headless (-hl) or hybrid (-hh) mode is required if -ho, -nos, -sc or -scp are set")
	}
	// A switch written with its value as a separate item is dropped, because the
	// browser cannot be started with a switch whose value is another argument.
	// Say so once here instead of in the parser, which runs on every call.
	for _, headlessSwitch := range options.HeadlessSwitchesWithSeparatedValues() {
		gologger.Warning().Msgf("-ho %s is written with its value as a separate item, which is dropped: write it as %s=value", headlessSwitch, headlessSwitch)
	}
	if len(options.BlockResources) > 0 {
		if !options.Headless && !options.HeadlessHybrid && options.ChromeWSUrl == "" {
			return errkit.New("headless (-hl), hybrid (-hh) or -cwu mode is required if -block-resources is set")
		}
		if _, err := blocker.ResourceTypes(options.BlockResources); err != nil {
			return errkit.Wrap(err, "invalid -block-resources")
		}
	}
	if options.SystemChromePath != "" {
		if !fileutil.FileExists(options.SystemChromePath) {
			return errkit.New("specified system chrome binary does not exist")
		}
	}
	if options.StatsInterval != 0 {
		options.ShowStatistics = true
	}
	if options.ShowStatistics && options.StatsInterval <= 0 {
		options.StatsInterval = 5
	}
	if options.StoreResponseDir != "" && !options.StoreResponse {
		gologger.Debug().Msgf("store response directory specified, enabling \"sr\" flag automatically\n")
		options.StoreResponse = true
	}
	for _, mr := range options.OutputMatchRegex {
		cr, err := regexp.Compile(mr)
		if err != nil {
			return errkit.Wrap(err, "Invalid value for match regex option")
		}
		options.MatchRegex = append(options.MatchRegex, cr)
	}
	for _, fr := range options.OutputFilterRegex {
		cr, err := regexp.Compile(fr)
		if err != nil {
			return errkit.Wrap(err, "Invalid value for filter regex option")
		}
		options.FilterRegex = append(options.FilterRegex, cr)
	}
	if options.KnownFiles != "" && options.MaxDepth < 3 {
		gologger.Info().Msgf("Depth automatically set to 3 to accommodate the `--known-files` option (originally set to %d).", options.MaxDepth)
		options.MaxDepth = 3
	}
	gologger.DefaultLogger.SetFormatter(formatter.NewCLI(options.NoColors))
	return nil
}

// readCustomFormConfig reads custom form fill config
func readCustomFormConfig(formConfig string) error {
	file, err := os.Open(formConfig)
	if err != nil {
		return errkit.Wrap(err, "could not read form config")
	}
	defer func() {
		if err := file.Close(); err != nil {
			gologger.Error().Msgf("Error closing file: %v\n", err)
		}
	}()

	var data utils.FormFillData
	if err := yaml.NewDecoder(file).Decode(&data); err != nil {
		return errkit.Wrap(err, "could not decode form config")
	}
	data.Resolve()
	utils.FormData = data
	return nil
}

// parseInputs parses the inputs returning a slice of URLs
func (r *Runner) parseInputs() []string {
	values := make(map[string]struct{})
	add := func(raw string) {
		if value := strings.TrimSpace(raw); value != "" {
			values[value] = struct{}{}
		}
	}
	for _, url := range r.options.URLs {
		add(url)
	}
	if r.stdin {
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			add(scanner.Text())
		}
	}
	final := make([]string, 0, len(values))
	for k := range values {
		final = append(final, k)
	}
	return final
}

func initExampleFormFillConfig() error {
	homedir, err := os.UserHomeDir()
	if err != nil {
		return errkit.Wrap(err, "could not get home directory")
	}
	defaultConfig := filepath.Join(homedir, ".config", "katana", "form-config.yaml")

	if fileutil.FileExists(defaultConfig) {
		return readCustomFormConfig(defaultConfig)
	}
	if err := os.MkdirAll(filepath.Dir(defaultConfig), 0775); err != nil {
		return err
	}
	exampleConfig, err := os.Create(defaultConfig)
	if err != nil {
		return errkit.Wrap(err, "could not get home directory")
	}
	defer func() {
		if err := exampleConfig.Close(); err != nil {
			gologger.Error().Msgf("Error closing example config: %v\n", err)
		}
	}()

	err = yaml.NewEncoder(exampleConfig).Encode(utils.DefaultFormFillData)
	return err
}
