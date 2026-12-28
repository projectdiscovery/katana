package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

func newTestOptions() *types.Options {
	return &types.Options{
		MaxDepth: 2,
		URLs:     []string{"https://example.com"},
	}
}

func TestParseInputsIgnoresBlankLines(t *testing.T) {
	const target = "https://localhost/report"
	t.Run("flags", func(t *testing.T) {
		r := Runner{options: &types.Options{URLs: []string{"", " \t ", " " + target + " ", target}}}
		require.Equal(t, []string{target}, r.parseInputs())

		r.options.URLs = []string{"", " \t "}
		require.Empty(t, r.parseInputs())
	})

	t.Run("stdin", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "stdin.txt")
		require.NoError(t, os.WriteFile(path, []byte("\n \t\n "+target+" \n"+target+"\n"), 0o600))
		input, err := os.Open(path)
		require.NoError(t, err)
		previous := os.Stdin
		os.Stdin = input
		t.Cleanup(func() {
			os.Stdin = previous
			require.NoError(t, input.Close())
		})

		r := Runner{stdin: true, options: &types.Options{}}
		require.Equal(t, []string{target}, r.parseInputs())
	})
}

func TestValidatePageLoadStrategy(t *testing.T) {
	t.Run("valid strategies are accepted", func(t *testing.T) {
		for _, strategy := range []string{"heuristic", "load", "domcontentloaded", "networkidle", "none"} {
			opts := newTestOptions()
			opts.PageLoadStrategy = strategy
			err := validateOptions(opts)
			require.NoError(t, err, "strategy %q should be valid", strategy)
			require.Equal(t, strategy, opts.PageLoadStrategy)
		}
	})

	t.Run("empty strategy defaults to heuristic", func(t *testing.T) {
		opts := newTestOptions()
		opts.PageLoadStrategy = ""
		err := validateOptions(opts)
		require.NoError(t, err)
		require.Equal(t, "heuristic", opts.PageLoadStrategy)
	})

	t.Run("invalid strategy is rejected", func(t *testing.T) {
		opts := newTestOptions()
		opts.PageLoadStrategy = "invalid"
		err := validateOptions(opts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "invalid page-load-strategy")
	})
}

func TestValidateCrawlStrategy(t *testing.T) {
	t.Run("requires headless mode", func(t *testing.T) {
		opts := newTestOptions()
		opts.CrawlStrategy = "fast"
		err := validateOptions(opts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "-crawl-strategy requires")
	})

	t.Run("applies preset when headless", func(t *testing.T) {
		opts := newTestOptions()
		opts.Headless = true
		opts.CrawlStrategy = "fast"
		opts.MaxDepth = 99
		err := validateOptions(opts)
		require.NoError(t, err)
		require.Equal(t, 2, opts.MaxDepth)
		require.Equal(t, "domcontentloaded", opts.PageLoadStrategy)
		require.Equal(t, 1, opts.DOMWaitTime)
	})

	t.Run("thorough disables FilterSimilar", func(t *testing.T) {
		opts := newTestOptions()
		opts.Headless = true
		opts.CrawlStrategy = "thorough"
		opts.FilterSimilar = true
		err := validateOptions(opts)
		require.NoError(t, err)
		require.Equal(t, 5, opts.MaxDepth)
		require.Equal(t, "heuristic", opts.PageLoadStrategy)
		require.Equal(t, 3, opts.RewalkSample)
		require.Equal(t, 3, opts.ExplosionBudget)
		require.Equal(t, 2, opts.ExplosionHamming)
		require.False(t, opts.FilterSimilar)
	})
}

func TestValidateHeadlessFlags(t *testing.T) {
	t.Run("headless and hybrid are mutually exclusive", func(t *testing.T) {
		opts := newTestOptions()
		opts.Headless = true
		opts.HeadlessHybrid = true
		err := validateOptions(opts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "mutually exclusive")
	})

	t.Run("no-sandbox without headless mode fails", func(t *testing.T) {
		opts := newTestOptions()
		opts.HeadlessNoSandbox = true
		err := validateOptions(opts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "headless")
	})

	t.Run("no-sandbox with headless mode succeeds", func(t *testing.T) {
		opts := newTestOptions()
		opts.Headless = true
		opts.HeadlessNoSandbox = true
		err := validateOptions(opts)
		require.NoError(t, err)
	})

	t.Run("lazy scrolling requires pure headless mode", func(t *testing.T) {
		opts := newTestOptions()
		opts.MaxScrollSteps = 4
		err := validateOptions(opts)
		require.ErrorContains(t, err, "headless")
	})

	t.Run("lazy scrolling is accepted in pure headless mode", func(t *testing.T) {
		opts := newTestOptions()
		opts.Headless = true
		opts.MaxScrollSteps = 4
		require.NoError(t, validateOptions(opts))
	})

	t.Run("lazy scrolling is accepted when auto-login enables headless", func(t *testing.T) {
		opts := newTestOptions()
		opts.AuthCredentials = "user:pass"
		opts.MaxScrollSteps = 4
		require.NoError(t, validateOptions(opts))
		require.True(t, opts.Headless)
	})

	t.Run("lazy scrolling still requires pure headless with hybrid auto-login", func(t *testing.T) {
		opts := newTestOptions()
		opts.HeadlessHybrid = true
		opts.AuthCredentials = "user:pass"
		opts.MaxScrollSteps = 4
		require.ErrorContains(t, validateOptions(opts), "max-scroll-steps")
	})

	t.Run("negative lazy scroll limit is rejected", func(t *testing.T) {
		opts := newTestOptions()
		opts.Headless = true
		opts.MaxScrollSteps = -1
		require.ErrorContains(t, validateOptions(opts), "cannot be negative")
	})

	t.Run("system-chrome without headless or hybrid mode fails", func(t *testing.T) {
		opts := newTestOptions()
		opts.UseInstalledChrome = true
		err := validateOptions(opts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "headless")
	})

	t.Run("system-chrome with headless mode succeeds", func(t *testing.T) {
		opts := newTestOptions()
		opts.Headless = true
		opts.UseInstalledChrome = true
		err := validateOptions(opts)
		require.NoError(t, err)
	})

	t.Run("system-chrome with hybrid mode succeeds", func(t *testing.T) {
		opts := newTestOptions()
		opts.HeadlessHybrid = true
		opts.UseInstalledChrome = true
		err := validateOptions(opts)
		require.NoError(t, err)
	})
}

func TestValidateRecordedFlow(t *testing.T) {
	writeFlow := func(t *testing.T, contents string) string {
		t.Helper()
		path := t.TempDir() + "/flow.json"
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
		return path
	}

	t.Run("missing file is rejected", func(t *testing.T) {
		opts := newTestOptions()
		opts.RecordedFlow = "/no/such/recorded-flow.json"
		err := validateOptions(opts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "does not exist")
	})

	t.Run("forces headless and accepts chrome recording with credentials", func(t *testing.T) {
		flow := `{
		  "title": "login",
		  "steps": [
		    {"type": "navigate", "url": "https://example.com/login"},
		    {"type": "change", "value": "dave", "selectors": [["#email"]]},
		    {"type": "change", "value": "secret", "selectors": [["#password"]]},
		    {"type": "click", "selectors": [["#submit"]]}
		  ]
		}`
		opts := newTestOptions()
		opts.RecordedFlow = writeFlow(t, flow)
		opts.AuthCredentials = "dave:secret"
		err := validateOptions(opts)
		require.NoError(t, err)
		require.True(t, opts.Headless, "recorded flow should enable headless")
	})

	t.Run("requires credentials when placeholders remain", func(t *testing.T) {
		flow := `{
		  "steps": [
		    {"type": "change", "value": "x", "selectors": [["#password"]]}
		  ]
		}`
		opts := newTestOptions()
		opts.RecordedFlow = writeFlow(t, flow)
		err := validateOptions(opts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "auto-login")
	})

	t.Run("disables hybrid when recorded flow is set", func(t *testing.T) {
		flow := `{"steps":[{"action":"navigate","value":"https://example.com"},{"action":"click","selector":"#submit"}]}`
		opts := newTestOptions()
		opts.HeadlessHybrid = true
		opts.RecordedFlow = writeFlow(t, flow)
		err := validateOptions(opts)
		require.NoError(t, err)
		require.False(t, opts.HeadlessHybrid)
		require.True(t, opts.Headless)
	})

	t.Run("requires absolute web navigation", func(t *testing.T) {
		opts := newTestOptions()
		opts.RecordedFlow = writeFlow(t, `{"steps":[{"action":"navigate","value":"about:blank"},{"action":"click","selector":"#submit"}]}`)
		err := validateOptions(opts)
		require.ErrorContains(t, err, "absolute http(s) navigate step")
	})

	t.Run("rejects invalid explicit action before launching browser", func(t *testing.T) {
		opts := newTestOptions()
		opts.RecordedFlow = writeFlow(t, `{"steps":[{"action":"navigate","value":"https://example.com"},{"action":"evaluate","value":"alert(1)"}]}`)
		err := validateOptions(opts)
		require.ErrorContains(t, err, "unknown action")
	})

	t.Run("requires an action after navigation", func(t *testing.T) {
		opts := newTestOptions()
		opts.RecordedFlow = writeFlow(t, `{"steps":[{"action":"navigate","value":"https://example.com"}]}`)
		err := validateOptions(opts)
		require.ErrorContains(t, err, "at least one action")
	})
}

func TestValidateStatsFlags(t *testing.T) {
	t.Run("stats defaults to a 5 second interval", func(t *testing.T) {
		opts := newTestOptions()
		opts.ShowStatistics = true
		require.NoError(t, validateOptions(opts))
		require.Equal(t, 5, opts.StatsInterval)
	})

	t.Run("stats interval enables stats", func(t *testing.T) {
		opts := newTestOptions()
		opts.StatsInterval = 2
		require.NoError(t, validateOptions(opts))
		require.True(t, opts.ShowStatistics)
		require.Equal(t, 2, opts.StatsInterval)
	})
}

func TestValidateAIProvider(t *testing.T) {
	t.Run("jev needs no url or model", func(t *testing.T) {
		opts := newTestOptions()
		opts.AIProvider = "jev"
		opts.AIRecord = "answers.json"
		require.NoError(t, validateOptions(opts))
	})

	t.Run("unknown provider is rejected", func(t *testing.T) {
		opts := newTestOptions()
		opts.AIProvider = "gpt"
		require.ErrorContains(t, validateOptions(opts), "invalid -ai-provider")
	})

	t.Run("replay excludes a live provider", func(t *testing.T) {
		opts := newTestOptions()
		opts.AIProvider = "jev"
		opts.AIReplay = "answers.json"
		require.Error(t, validateOptions(opts))
	})

	t.Run("record needs a live provider", func(t *testing.T) {
		opts := newTestOptions()
		opts.AIRecord = "answers.json"
		require.ErrorContains(t, validateOptions(opts), "-ai-record requires")
	})
}

func TestValidateChromeWSHeaders(t *testing.T) {
	t.Run("headers without -cwu fail", func(t *testing.T) {
		opts := newTestOptions()
		opts.ChromeWSHeaders = []string{"Authorization: Bearer abc"}
		err := validateOptions(opts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "-chrome-ws-url")
	})

	t.Run("malformed header fails without echoing the value", func(t *testing.T) {
		opts := newTestOptions()
		opts.ChromeWSUrl = "ws://127.0.0.1:9222"
		opts.ChromeWSHeaders = []string{"Bearer-secret-value"}
		err := validateOptions(opts)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "secret-value")
	})

	t.Run("headers with -cwu succeed", func(t *testing.T) {
		opts := newTestOptions()
		opts.ChromeWSUrl = "wss://browser.example.com"
		opts.ChromeWSHeaders = []string{"Authorization: Bearer abc"}
		require.NoError(t, validateOptions(opts))
	})
}

func TestValidateStalePages(t *testing.T) {
	opts := newTestOptions()
	opts.StalePages = 5
	require.NoError(t, validateOptions(opts), "the standard engine supports it")

	opts = newTestOptions()
	opts.StalePages = 5
	opts.HeadlessHybrid = true
	require.NoError(t, validateOptions(opts), "the hybrid engine supports it")

	opts = newTestOptions()
	opts.StalePages = 5
	opts.Headless = true
	require.ErrorContains(t, validateOptions(opts), "-stale-pages is not supported")

	// -cwu selects the pure headless engine, with or without -hh
	opts = newTestOptions()
	opts.StalePages = 5
	opts.ChromeWSUrl = "ws://127.0.0.1:9222"
	require.ErrorContains(t, validateOptions(opts), "-stale-pages is not supported")
	opts.HeadlessHybrid = true
	require.ErrorContains(t, validateOptions(opts), "-stale-pages is not supported")
}

func TestValidateBlockResources(t *testing.T) {
	t.Run("needs a headless engine", func(t *testing.T) {
		opts := newTestOptions()
		opts.BlockResources = []string{"image"}
		require.ErrorContains(t, validateOptions(opts), "-block-resources")
	})

	t.Run("accepts known types with headless", func(t *testing.T) {
		opts := newTestOptions()
		opts.HeadlessHybrid = true
		opts.BlockResources = []string{"image", "media", "font"}
		require.NoError(t, validateOptions(opts))
	})

	t.Run("rejects unknown types", func(t *testing.T) {
		opts := newTestOptions()
		opts.Headless = true
		opts.BlockResources = []string{"stylesheet"}
		require.ErrorContains(t, validateOptions(opts), "invalid -block-resources")
	})
}

func TestValidatePageClassifyNeedsAnEngineThatClassifies(t *testing.T) {
	t.Run("rejected with the pure headless engine", func(t *testing.T) {
		opts := newTestOptions()
		opts.Headless = true
		opts.PageClassify = true
		err := validateOptions(opts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "page-classify")
	})

	t.Run("rejected when -cwu forces the pure headless engine", func(t *testing.T) {
		opts := newTestOptions()
		opts.ChromeWSUrl = "ws://127.0.0.1:9222/devtools/browser/x"
		opts.PageClassify = true
		err := validateOptions(opts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "page-classify")
	})

	// -al and -rf switch the pure headless engine on themselves, after the
	// engine flags are read, so a check that runs before them lets -pcl through
	// to a run that will ignore it.
	t.Run("rejected when -al switches the pure headless engine on", func(t *testing.T) {
		opts := newTestOptions()
		opts.AuthCredentials = "user:pass"
		opts.PageClassify = true
		err := validateOptions(opts)
		require.Error(t, err)
		require.Contains(t, err.Error(), "page-classify")
	})

	t.Run("accepted by the standard engine", func(t *testing.T) {
		opts := newTestOptions()
		opts.PageClassify = true
		require.NoError(t, validateOptions(opts))
	})

	t.Run("accepted by the hybrid engine", func(t *testing.T) {
		opts := newTestOptions()
		opts.HeadlessHybrid = true
		opts.PageClassify = true
		require.NoError(t, validateOptions(opts))
	})
}
