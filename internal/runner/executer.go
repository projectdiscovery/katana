package runner

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/utils/errkit"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/remeh/sizedwaitgroup"
)

// ExecuteCrawling executes the crawling main loop
func (r *Runner) ExecuteCrawling() error {
	if r.crawler == nil {
		return errkit.New("crawler is not initialized")
	}
	inputs := r.parseInputs()
	if len(inputs) == 0 {
		return errkit.New("no input provided for crawling")
	}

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
func addSchemeIfNotExists(inputURL string) string {
	// a scheme is case-insensitive (RFC 3986 3.1), so HTTP://example.com is
	// the same URL as http://example.com, but the parser refuses the upper
	// case spelling and the input crawls nothing while the run still exits 0
	// a URL copied out of a Windows file can carry a byte order mark, and one
	// copied out of a table can carry spaces around it
	inputURL = trimInputURL(inputURL)
	inputURL = lowerScheme(inputURL)
	// a fragment is never sent to the server, so the URL that is crawled and
	// the URL that is reported name the same page only when it is gone
	inputURL = stripFragment(inputURL)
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

// lowerScheme folds the scheme of raw to lower case and leaves the rest of
// the URL as it is. A string whose first segment is not a scheme is returned
// unchanged, so a path with a colon in it keeps its bytes.
func lowerScheme(raw string) string {
	i := strings.Index(raw, urlutil.SchemeSeparator)
	if i <= 0 {
		return raw
	}
	for j := 0; j < i; j++ {
		c := raw[j]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case j > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return raw
		}
	}
	return strings.ToLower(raw[:i]) + raw[i:]
}

// stripFragment drops the fragment of an input URL.
func stripFragment(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		return raw[:i]
	}
	return raw
}

// trimInputURL drops the spaces around an input URL and a leading byte order
// mark, neither of which is part of the URL and both of which make it fail to
// parse.
func trimInputURL(raw string) string {
	raw = strings.TrimSpace(raw)
	return strings.TrimPrefix(raw, "\ufeff")
}
