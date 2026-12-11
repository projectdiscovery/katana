package runner

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"github.com/stretchr/testify/require"
)

// recordingCrawler records the seeds the runner hands to the crawl engine.
type recordingCrawler struct {
	crawled []string
}

func (c *recordingCrawler) Crawl(url string) error {
	c.crawled = append(c.crawled, url)
	return nil
}

func (c *recordingCrawler) Close() error { return nil }

// countingWriter is the output writer the run's completion message reads.
type countingWriter struct{}

func (countingWriter) Close() error                 { return nil }
func (countingWriter) Write(*output.Result) error   { return nil }
func (countingWriter) WriteErr(*output.Error) error { return nil }
func (countingWriter) GetResultCount() int64        { return 0 }

// seedRunRunner builds a runner that records the seeds it crawls instead of
// crawling them, behind the -exclude policy built from excludes.
func seedRunRunner(t *testing.T, excludes []string, targets ...string) (*Runner, *recordingCrawler) {
	t.Helper()

	policy, err := newNetworkPolicy(excludes)
	require.NoError(t, err)

	crawler := &recordingCrawler{}
	return &Runner{
		options:        &types.Options{URLs: targets, Parallelism: 1},
		crawlerOptions: &types.CrawlerOptions{OutputWriter: countingWriter{}},
		state:          &RunnerState{InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}]()},
		networkpolicy:  policy,
		crawler:        crawler,
	}, crawler
}

// -exclude is a host filter and the seed targets are matched the same way as
// every discovered URL: against the host (with port), not the whole input. A
// regex written for a host name therefore excludes a seed given with its
// scheme too, instead of only the links the crawl discovers on it.
func TestSeedExcludeMatchesHostNotPath(t *testing.T) {
	runner, crawler := seedRunRunner(t, []string{`^127\.0\.0\.1`}, "http://127.0.0.1:18999/")

	require.NoError(t, runner.ExecuteCrawling())
	require.Empty(t, crawler.crawled, "a seed on a host the -exclude regex denies must not be crawled")
}

// A seed the policy allows is still crawled, so the host match keeps the
// verdict the input form had.
func TestSeedExcludeKeepsAllowedHosts(t *testing.T) {
	runner, crawler := seedRunRunner(t, []string{`^excluded\.test$`}, "http://127.0.0.1:18999/")

	require.NoError(t, runner.ExecuteCrawling())
	require.Equal(t, []string{"http://127.0.0.1:18999/"}, crawler.crawled)
}

func TestSeedExcludeSchemelessWithPath(t *testing.T) {
	runner, crawler := seedRunRunner(t, []string{`^excluded\.test$`}, "excluded.test/path")

	require.NoError(t, runner.ExecuteCrawling())
	require.Empty(t, crawler.crawled, "schemeless seed with path on excluded host must not be crawled")
	require.Empty(t, runner.state.InFlightUrls.GetAll(), "excluded seed must be removed from InFlightUrls")
}

func TestSeedExcludeIPLiteralWithoutPort(t *testing.T) {
	runner, crawler := seedRunRunner(t, []string{`^127\.0\.0\.1`}, "http://127.0.0.1/")

	require.NoError(t, runner.ExecuteCrawling())
	require.Empty(t, crawler.crawled, "IP-literal seed without port matching regex deny rule must not be crawled")
	require.Empty(t, runner.state.InFlightUrls.GetAll(), "excluded IP-literal seed must be removed from InFlightUrls")
}

func TestSeedExcludeHostnameWithPath(t *testing.T) {
	runner, crawler := seedRunRunner(t, []string{`^excluded\.test$`}, "https://excluded.test/some/path", "https://allowed.test/excluded.test")

	require.NoError(t, runner.ExecuteCrawling())
	require.Equal(t, []string{"https://allowed.test/excluded.test"}, crawler.crawled)
	require.Empty(t, runner.state.InFlightUrls.GetAll(), "InFlightUrls must be empty after crawling completes")
}
