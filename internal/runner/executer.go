package runner

import (
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/utils/errkit"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/remeh/sizedwaitgroup"
)

// ExecuteCrawling executes the crawling main loop
func (r *Runner) ExecuteCrawling() error {
	if r.crawler == nil {
		return errkit.New("crawler is not initialized")
	}
	// the policy is asked about the spelling the target was given in and about
	// the one the crawl requests: a host in its own script and its ASCII form
	// are one host, and an exclusion written either way has to hold
	allowed := func(target string) bool {
		return r.networkpolicy.Validate(target) && common.ValidateNetworkPolicy(r.networkpolicy, addSchemeIfNotExists(target))
	}
	raw := r.parseInputs()
	if len(raw) == 0 {
		return errkit.New("no input provided for crawling")
	}
	// a run whose every target is excluded still runs: it crawls nothing and
	// reports that, as it did before the targets were normalized here
	inputs := dedupeTargets(raw, allowed)

	for _, input := range inputs {
		_ = r.state.InFlightUrls.Set(addSchemeIfNotExists(input), struct{}{})
	}

	// Track crawl timing
	startTime := time.Now()

	defer func() {
		if err := r.crawler.Close(); err != nil {
			gologger.Error().Msgf("Error closing crawler: %v\n", err)
		}
	}()

	var done atomic.Int64
	if r.options.ShowStatistics {
		defer r.startStats(startTime, &done, len(inputs))()
	}

	wg := sizedwaitgroup.New(r.options.Parallelism)
	for _, input := range inputs {
		normalized := addSchemeIfNotExists(input)
		// the policy is a host filter, and a target is denied if it matches as
		// given or as a host: a regex written for a host name then excludes a
		// seed given with its scheme the same way it already excludes every
		// discovered URL on that host, while a value that matched the target
		// before keeps excluding it
		if !r.networkpolicy.Validate(input) || !common.ValidateNetworkPolicy(r.networkpolicy, normalized) {
			gologger.Info().Msgf("Skipping excluded host %s", input)
			r.state.InFlightUrls.Delete(normalized)
			done.Add(1)
			continue
		}
		wg.Add()
		go func(input string) {
			defer wg.Done()
			defer done.Add(1)

			if err := r.crawler.Crawl(input); err != nil {
				gologger.Warning().Msgf("Could not crawl %s: %s", input, err)
			}
			r.state.InFlightUrls.Delete(input)
		}(normalized)
	}
	wg.Wait()

	// Show completion message with stats
	r.showCompletionStats(startTime)

	return nil
}

// scheme less urls are skipped and are required for headless mode and other purposes
// this method adds scheme if given input does not have any
// addSchemeIfNotExists returns the target with a scheme, and with an
// internationalized host in the ASCII form the crawl can request.
func addSchemeIfNotExists(inputURL string) string {
	return asciiHostURL(withScheme(inputURL))
}

// asciiHostURL returns rawURL with an internationalized host written in its
// ASCII form. A URL that is already ASCII, or one that does not parse, comes
// back unchanged.
func asciiHostURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" || isASCIIString(parsed.Host) {
		return rawURL
	}
	ascii := navigation.AsciiHostPort(parsed.Host)
	if ascii == parsed.Host {
		return rawURL
	}
	parsed.Host = ascii
	return parsed.String()
}

// isASCIIString reports whether every byte of s is ASCII.
func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// dedupeTargets returns the targets with a scheme and without repeats. Two
// targets that differ only in the spelling of an internationalized host are one
// target, and crawling it twice would report every page of it twice.
func dedupeTargets(inputs []string, allowed func(string) bool) []string {
	unique := make([]string, 0, len(inputs))
	seen := make(map[string]struct{}, len(inputs))
	for _, input := range inputs {
		if allowed != nil && !allowed(input) {
			gologger.Info().Msgf("Skipping excluded host %s", input)
			continue
		}
		target := addSchemeIfNotExists(input)
		if _, ok := seen[target]; ok {
			continue
		}
		seen[target] = struct{}{}
		unique = append(unique, target)
	}
	return unique
}

func withScheme(inputURL string) string {
	if strings.HasPrefix(inputURL, urlutil.HTTP+urlutil.SchemeSeparator) || strings.HasPrefix(inputURL, urlutil.HTTPS+urlutil.SchemeSeparator) {
		return inputURL
	}
	toParse := inputURL
	if i := strings.Index(inputURL, urlutil.SchemeSeparator); i != -1 && strings.Contains(inputURL[:i], "/") {
		toParse = urlutil.HTTPS + urlutil.SchemeSeparator + inputURL
	}
	parsed, err := urlutil.Parse(toParse)
	if err != nil {
		gologger.Warning().Msgf("input %v is not a valid url got %v", inputURL, err)
		return inputURL
	}
	if parsed.Port() != "" && (parsed.Port() == "80" || parsed.Port() == "8080") {
		return urlutil.HTTP + urlutil.SchemeSeparator + inputURL
	} else {
		return urlutil.HTTPS + urlutil.SchemeSeparator + inputURL
	}
}

// showCompletionStats shows the final crawl completion message with timing and stats
func (r *Runner) showCompletionStats(startTime time.Time) {
	// Calculate elapsed time
	elapsed := time.Since(startTime)

	// Get total endpoints discovered
	endpointCount := r.crawlerOptions.OutputWriter.GetResultCount()

	// Format elapsed time in human-readable format
	timeStr := formatDuration(elapsed)

	// Show content similarity stats first if enabled
	if r.crawlerOptions.ContentSimilarity != nil {
		st := r.crawlerOptions.ContentSimilarity.Stats()
		if st.Processed > 0 {
			filterRate := float64(st.Filtered) / float64(st.Processed) * 100
			gologger.Info().Msgf("Content similarity (%s): %d processed, %d accepted, %d filtered - %.1f%% filter rate",
				r.crawlerOptions.ContentSimilarity.Mode(), st.Processed, st.Accepted, st.Filtered, filterRate)
		}
	}

	// Show clean completion message
	gologger.Info().Msgf("Crawl completed in %s. %d endpoints found.", timeStr, endpointCount)
}

// formatDuration formats a duration in human-readable format
func formatDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Nanoseconds()/1e6)
	}

	hours := int(d.Hours())
	minutes := int(d.Minutes()) % 60
	seconds := int(d.Seconds()) % 60

	if hours > 0 {
		return fmt.Sprintf("%dh %dm %ds", hours, minutes, seconds)
	} else if minutes > 0 {
		return fmt.Sprintf("%dm %ds", minutes, seconds)
	} else {
		return fmt.Sprintf("%ds", seconds)
	}
}
