package headless

//nolint:depguard // the test imports katana and testify, which depguard's default list does not allow
import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/stretchr/testify/require"
)

const (
	siteRoot   = "https://example.com/"
	siteBase   = "https://example.com"
	similarURL = siteBase + "/u/%d.html"
)

type recordingWriter struct {
	stubWriter

	urls    []string
	results []*output.Result
}

func (w *recordingWriter) Write(r *output.Result) error {
	w.urls = append(w.urls, r.Request.URL)
	w.results = append(w.results, r)

	return nil
}

// foundRow is the request-only result of a URL found in a response.
func foundRow(rawURL string) *output.Result {
	//nolint:exhaustruct,exhaustruct_v5 // a found row carries only its request
	return &output.Result{Request: &navigation.Request{URL: rawURL}}
}

// fetchedRow is the result of a browser fetch of rawURL.
func fetchedRow(t *testing.T, rawURL string) *output.Result {
	t.Helper()

	row := pageLinking(t)
	row.Request.URL = rawURL

	return row
}

// pageLinking returns a response at siteRoot that links to the given URLs.
func pageLinking(t *testing.T, urls ...string) *output.Result {
	t.Helper()

	var body strings.Builder
	for _, u := range urls {
		fmt.Fprintf(&body, `<a href=%q>link</a>`, u)
	}

	//nolint:exhaustruct,exhaustruct_v5 // only the request and response matter to the analysis
	return &output.Result{
		Request:  &navigation.Request{URL: siteRoot},
		Response: makeResponse(t, siteRoot, body.String()),
	}
}

func similarURLs(from, to int) []string {
	urls := make([]string, 0, to-from+1)
	for i := from; i <= to; i++ {
		urls = append(urls, fmt.Sprintf(similarURL, i))
	}

	return urls
}

// Finding a URL must not take the row of its later fetch (#2299).
func TestFoundURLLeavesFetchUnique(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, false)
	page := pageLinking(t, siteBase+"/b")

	require.True(t, crawl.registerFetched("", siteRoot))

	results := crawl.performAdditionalAnalysis(page, "")
	require.Len(t, results, 1)
	require.Empty(t, crawl.performAdditionalAnalysis(page, ""), "a found URL is reported once")
	require.True(t, crawl.registerFetched("", siteBase+"/b"), "the fetch of a found URL must still get its row")
	require.Empty(t, crawl.performAdditionalAnalysis(page, ""), "a fetched URL is not reported as found")
}

func TestWriteUnfetchedSkipsFetched(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, false)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer
	found := []*output.Result{foundRow(siteBase + "/fetched"), foundRow(siteBase + "/unfetched")}

	require.True(t, crawl.registerFetched("", siteBase+"/fetched"))

	crawl.writeUnfetched("", found)

	require.Equal(t, []string{siteBase + "/unfetched"}, writer.urls)
}

// With -filter-similar, whether a URL was fetched must not depend on what the
// similarity trie had learned when the URL was found or fetched.
func TestWriteUnfetchedFetchedBeforeTrieLearns(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, true)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer
	first := fmt.Sprintf(similarURL, 1)

	// One page links to u/1 and the browser fetches it, while its key is
	// still the exact URL.
	require.True(t, crawl.registerFetched("", siteRoot))

	found := crawl.performAdditionalAnalysis(pageLinking(t, first), "")
	require.Len(t, found, 1)
	require.True(t, crawl.registerFetched("", first))

	// A later page teaches the trie that u/N is a parameter.
	found = append(found, crawl.performAdditionalAnalysis(pageLinking(t, similarURLs(2, 15)...), "")...)

	crawl.writeUnfetched("", found)

	require.NotContains(t, writer.urls, first, "u/1 was fetched: its found row must not be written too")
}

// With -filter-similar, found links whose similar URLs were not fetched keep
// their rows even after the trie learned from the whole batch.
func TestWriteUnfetchedKeepsFoundRowsUnderFilterSimilar(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, true)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer

	require.True(t, crawl.registerFetched("", siteRoot))

	found := crawl.performAdditionalAnalysis(pageLinking(t, similarURLs(1, 15)...), "")
	require.Len(t, found, 11, "the similarity filter folds the links past the threshold")

	require.True(t, crawl.registerFetched("", fmt.Sprintf(similarURL, 1)))

	crawl.writeUnfetched("", found)

	require.Len(t, writer.urls, 10, "all found rows but the fetched one are written")
	require.NotContains(t, writer.urls, fmt.Sprintf(similarURL, 1))
}

// A URL similar to a fetched one is not reported as found, as before.
func TestFoundURLSimilarToFetchedIsDropped(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, true)

	for _, u := range similarURLs(1, 11) {
		crawl.registerFetched("", u)
	}

	require.Empty(t, crawl.performAdditionalAnalysis(pageLinking(t, fmt.Sprintf(similarURL, 12)), ""))
}

// With -ignore-query-params, a fetch of one query string covers the others.
func TestWriteUnfetchedIgnoresQueryParams(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, true, false)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer

	require.True(t, crawl.registerFetched("", siteRoot))

	found := crawl.performAdditionalAnalysis(pageLinking(t, siteBase+"/p?a=2"), "")
	require.Len(t, found, 1)

	require.True(t, crawl.registerFetched("", siteBase+"/p?a=1"))

	crawl.writeUnfetched("", found)

	require.Empty(t, writer.urls, "/p was fetched, so the found /p?a=2 is not written")
}

// A browser page can report a response after the crawl ends: a found URL that
// arrives then is written at once, unless it was fetched.
func TestFoundRowsWritesRowsAddedAfterFlush(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, false)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer
	held := newFoundRows(func(rows []*output.Result) { crawl.writeUnfetched("", rows) })

	held.add([]*output.Result{foundRow(siteBase + "/held")})
	require.Empty(t, writer.urls, "rows wait for the end of the crawl")

	held.flush()
	require.Equal(t, []string{siteBase + "/held"}, writer.urls)

	require.True(t, crawl.registerFetched("", siteBase+"/fetched"))

	held.add([]*output.Result{foundRow(siteBase + "/late"), foundRow(siteBase + "/fetched")})

	require.Equal(t, []string{siteBase + "/held", siteBase + "/late"}, writer.urls)
}

// A repeated fetch of the same URL under -filter-similar gets no second row
// after the trie learns a parameter position.
func TestRegisterFetchedRepeatedAfterTrieLearns(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, true)
	crawl.options.Options.FilterSimilarThreshold = 2
	crawl.pathTrie = utils.NewPathTrie(2)
	first := fmt.Sprintf(similarURL, 1)

	require.True(t, crawl.registerFetched("", first))

	// Found links teach the trie without consuming their fetched rows.
	require.NotEmpty(t, crawl.performAdditionalAnalysis(pageLinking(t, similarURLs(2, 15)...), ""))

	require.False(t, crawl.registerFetched("", first), "the exact URL was already fetched")
}

// With -filter-similar, a fetch deduplicated as similar writes no fetched row,
// so it must not remove the held found row of its URL.
func TestSimilarFetchKeepsHeldFoundRow(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, true)
	crawl.options.Options.FilterSimilarThreshold = 2
	crawl.pathTrie = utils.NewPathTrie(2)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer

	found := crawl.performAdditionalAnalysis(pageLinking(t, siteBase+"/u/x"), "")
	require.Len(t, found, 1)
	crawl.newCrawlFound("").add(found)

	// Teach the trie that u/N is a parameter, then fetch a similar URL and
	// u/x itself. The u/x fetch is deduplicated and writes no row.
	crawl.performAdditionalAnalysis(pageLinking(t, siteBase+"/u/y", siteBase+"/u/z"), "")
	require.True(t, crawl.registerFetched("", siteBase+"/u/q"))
	require.False(t, crawl.registerFetched("", siteBase+"/u/x"))

	require.NoError(t, crawl.Close())

	require.Equal(t, []string{siteBase + "/u/x"}, writer.urls)
}

// A fetch of a held link by a later seed or a late response replaces its
// found row with the fetched one, and the engine writes one row at Close.
func TestCloseWritesFetchedRowInsteadOfHeldFoundRow(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, false)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer

	found := crawl.performAdditionalAnalysis(pageLinking(t, siteBase+"/x"), "")
	require.Len(t, found, 1)
	crawl.newCrawlFound("").add(found)

	require.True(t, crawl.registerFetched("", siteBase+"/x"))
	require.NoError(t, crawl.writeResult(fetchedRow(t, siteBase+"/x")))
	require.NoError(t, crawl.Close())

	require.Equal(t, []string{siteBase + "/x"}, writer.urls)
	require.Len(t, writer.results, 1)
	require.NotNil(t, writer.results[0].Response)
}

// A fetch arriving after the held row was written adds no second row.
func TestLateFetchAfterFlushWritesNoSecondRow(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, false)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer

	found := crawl.performAdditionalAnalysis(pageLinking(t, siteBase+"/x"), "")
	require.Len(t, found, 1)
	crawl.newCrawlFound("").add(found)
	require.NoError(t, crawl.Close())
	require.Equal(t, []string{siteBase + "/x"}, writer.urls)

	if crawl.registerFetched("", siteBase+"/x") {
		require.NoError(t, crawl.writeResult(fetchedRow(t, siteBase+"/x")))
	}

	require.Equal(t, []string{siteBase + "/x"}, writer.urls)
}

// Once the browser fetches a held link its row is released, so a large crawl
// does not keep every found link's row until Close.
func TestFetchReleasesHeldFoundRow(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, false)

	found := crawl.performAdditionalAnalysis(
		pageLinking(t, siteBase+"/fetched", siteBase+"/unfetched"),
		"",
	)
	require.Len(t, found, 2)
	held := crawl.newCrawlFound("")
	held.add(found)
	require.Len(t, held.rows, 2)

	require.True(t, crawl.registerFetched("", siteBase+"/fetched"))

	require.Len(t, held.rows, 1)
	require.Equal(t, siteBase+"/unfetched", held.rows[0].Request.URL)
}

// Completing a seed flushes its unfetched rows before Close, frees its entry
// from foundByScope, and still prevents a later seed's fetch from duplicating it.
func TestReleaseCrawlFoundWritesBeforeCloseAndReleasesMemory(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, false)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer

	found := crawl.performAdditionalAnalysis(pageLinking(t, siteBase+"/unfetched"), "")
	require.Len(t, found, 1)
	held := crawl.newCrawlFound("")
	held.add(found)

	crawl.releaseCrawlFound("", held)

	require.Equal(t, []string{siteBase + "/unfetched"}, writer.urls)
	require.Empty(t, crawl.foundByScope)
	require.False(t, crawl.registerFetched("", siteBase+"/unfetched"))
	require.NoError(t, crawl.Close())
	require.Equal(t, []string{siteBase + "/unfetched"}, writer.urls)
}

// Close flushes active crawls on interrupt, and releasing them afterward
// writes no second row.
func TestCloseFlushesActiveCrawlsOnce(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, false)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer

	found := crawl.performAdditionalAnalysis(pageLinking(t, siteBase+"/interrupted"), "")
	require.Len(t, found, 1)
	held := crawl.newCrawlFound("")
	held.add(found)

	require.NoError(t, crawl.Close())
	require.Equal(t, []string{siteBase + "/interrupted"}, writer.urls)

	crawl.releaseCrawlFound("", held)
	require.Equal(t, []string{siteBase + "/interrupted"}, writer.urls)
	require.Empty(t, crawl.foundByScope)
}

// When concurrent seeds share a scope, a fetch in one seed drops the held
// found row in the other so only the fetched row is written.
func TestConcurrentSeedsFetchRemovesHeldFoundRow(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, false)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer

	found := crawl.performAdditionalAnalysis(pageLinking(t, siteBase+"/shared"), "")
	require.Len(t, found, 1)
	seed1 := crawl.newCrawlFound("")
	seed2 := crawl.newCrawlFound("")
	seed1.add(found)

	require.True(t, crawl.registerFetched("", siteBase+"/shared"))
	require.NoError(t, crawl.writeResult(fetchedRow(t, siteBase+"/shared")))

	crawl.releaseCrawlFound("", seed1)
	crawl.releaseCrawlFound("", seed2)

	require.Equal(t, []string{siteBase + "/shared"}, writer.urls)
	require.Len(t, writer.results, 1)
	require.NotNil(t, writer.results[0].Response)
	require.Empty(t, crawl.foundByScope)
}

// Calling Headless.Close from OnResult during a found-row flush must not
// deadlock on fetchMu when another active crawl also has held rows.
func TestWriteUnfetchedOnResultCloseDoesNotDeadlock(t *testing.T) {
	t.Parallel()

	crawl := newTestHeadless(t, false, false)
	writer := new(recordingWriter)
	crawl.options.OutputWriter = writer
	crawl.options.Options.OnResult = func(_ output.Result) {
		_ = crawl.Close()
	}

	seed1 := crawl.newCrawlFound("")
	seed2 := crawl.newCrawlFound("")
	seed1.add([]*output.Result{foundRow(siteBase + "/one")})
	seed2.add([]*output.Result{foundRow(siteBase + "/two")})

	done := make(chan struct{})
	go func() {
		crawl.releaseCrawlFound("", seed1)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Headless.Close deadlocked on fetchMu when called from OnResult during flush")
	}

	require.ElementsMatch(t, []string{siteBase + "/one", siteBase + "/two"}, writer.urls)
}
