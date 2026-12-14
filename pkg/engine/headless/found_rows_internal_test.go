package headless

//nolint:depguard // the test imports katana and testify, which depguard's default list does not allow
import (
	"fmt"
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/stretchr/testify/require"
)

const (
	siteRoot   = "https://example.com/"
	siteBase   = "https://example.com"
	similarURL = siteBase + "/u/%d.html"
)

type recordingWriter struct {
	stubWriter

	urls []string
}

func (w *recordingWriter) Write(r *output.Result) error {
	w.urls = append(w.urls, r.Request.URL)

	return nil
}

// foundRow is the request-only result of a URL found in a response.
func foundRow(rawURL string) *output.Result {
	//nolint:exhaustruct,exhaustruct_v5 // a found row carries only its request
	return &output.Result{Request: &navigation.Request{URL: rawURL}}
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
