package headless

import (
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/engine/parser"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/katana/pkg/utils/filters"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/stretchr/testify/require"
)

func newTestHeadless(t *testing.T, ignoreQueryParams, filterSimilar bool) *Headless {
	t.Helper()

	filter, err := filters.NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	opts := &types.Options{
		IgnoreQueryParams: ignoreQueryParams,
		FilterSimilar:     filterSimilar,
	}
	crawlerOpts := &types.CrawlerOptions{
		Options:      opts,
		UniqueFilter: filter,
		Parser:       parser.NewResponseParser(),
	}
	h := &Headless{options: crawlerOpts}
	if filterSimilar {
		h.pathTrie = utils.NewPathTrie(opts.FilterSimilarThreshold)
	}
	return h
}

func TestIsUniqueURL(t *testing.T) {
	t.Run("scopes_are_independent", func(t *testing.T) {
		h := newTestHeadless(t, false, false)
		require.True(t, h.isUniqueURL("agent:anon|", "https://example.com/a"))
		require.True(t, h.isUniqueURL("agent:bob|", "https://example.com/a"), "another identity must still report the URL")
		require.False(t, h.isUniqueURL("agent:bob|", "https://example.com/a"))
	})

	t.Run("first_call_returns_true", func(t *testing.T) {
		h := newTestHeadless(t, false, false)
		require.True(t, h.isUniqueURL("", "https://example.com/a"))
	})

	t.Run("second_call_same_url_returns_false", func(t *testing.T) {
		h := newTestHeadless(t, false, false)
		require.True(t, h.isUniqueURL("", "https://example.com/a"))
		require.False(t, h.isUniqueURL("", "https://example.com/a"))
	})

	t.Run("different_urls_both_unique", func(t *testing.T) {
		h := newTestHeadless(t, false, false)
		require.True(t, h.isUniqueURL("", "https://example.com/a"))
		require.True(t, h.isUniqueURL("", "https://example.com/b"))
	})

	t.Run("ignore_query_params", func(t *testing.T) {
		h := newTestHeadless(t, true, false)
		require.True(t, h.isUniqueURL("", "https://example.com/page?id=1"))
		require.False(t, h.isUniqueURL("", "https://example.com/page?id=2"),
			"same path and key with different value should be duplicate when IgnoreQueryParams is set")
	})

	t.Run("query_params_matter_when_not_ignored", func(t *testing.T) {
		h := newTestHeadless(t, false, false)
		require.True(t, h.isUniqueURL("", "https://example.com/page?id=1"))
		require.True(t, h.isUniqueURL("", "https://example.com/page?id=2"),
			"different query param values should be unique when IgnoreQueryParams is off")
	})
}

func TestRealRequestTakesPriority(t *testing.T) {
	h := newTestHeadless(t, false, false)

	targetURL := "https://example.com/target"

	// Simulate the reordered RequestCallback: real request registers first.
	isUnique := h.isUniqueURL("", targetURL)
	require.True(t, isUnique, "real request should register as unique")

	// A later performAdditionalAnalysis call that discovers the same URL
	// should see it as already registered.
	require.False(t, h.isUniqueURL("", targetURL),
		"synthetic discovery of same URL should be filtered after real request registered it")
}

func makeResponse(t *testing.T, pageURL, html string) *navigation.Response {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err)
	parsed, err := url.Parse(pageURL)
	require.NoError(t, err)
	return &navigation.Response{
		Body:   html,
		Reader: doc,
		Resp:   &http.Response{Request: &http.Request{URL: parsed}},
	}
}

func TestPerformAdditionalAnalysisDedups(t *testing.T) {
	h := newTestHeadless(t, false, false)

	html := `<html><body>
		<a href="https://example.com/link1">Link 1</a>
		<a href="https://example.com/link2">Link 2</a>
		<a href="https://example.com/link1">Link 1 again</a>
		<a href="https://example.com/page">Self</a>
	</body></html>`

	pageURL := "https://example.com/page"
	rr := &output.Result{
		Request:  &navigation.Request{URL: pageURL},
		Response: makeResponse(t, pageURL, html),
	}

	// Register the real request URL first, as RequestCallback does.
	h.isUniqueURL("", rr.Request.URL)

	results := h.performAdditionalAnalysis(rr, "")

	// Count occurrences to verify dedup actually works (a map would hide duplicates).
	counts := make(map[string]int)
	for _, r := range results {
		counts[r.Request.URL]++
	}
	require.Equal(t, 1, counts["https://example.com/link1"], "link1 should appear exactly once")
	require.Equal(t, 1, counts["https://example.com/link2"], "link2 should appear exactly once")
	require.Equal(t, 0, counts["https://example.com/page"],
		"self-referencing page URL should be filtered since the real request already registered it")
	require.Len(t, results, 2, "only the two unique non-page links should be returned")
}

func TestPerformAdditionalAnalysisRespectsScopeValidator(t *testing.T) {
	html := `<html><body>
		<a href="https://example.com/in-scope">In scope</a>
		<a href="https://external.test/out-of-scope">Out of scope</a>
		<a href="http://10.0.0.1/excluded">Excluded</a>
	</body></html>`
	pageURL := "https://example.com/page"

	newScopedHeadless := func(t *testing.T, displayOutScope bool) (*Headless, func(string) bool) {
		t.Helper()
		h := newTestHeadless(t, false, false)
		h.options.Options.DisplayOutScope = displayOutScope
		sm, err := scope.NewManager(nil, nil, "rdn", false)
		require.NoError(t, err)
		np, err := networkpolicy.New(networkpolicy.Options{DenyList: []string{"10.0.0.1"}})
		require.NoError(t, err)
		h.options.ScopeManager = sm
		h.options.NetworkPolicy = np
		return h, validateScopeFunc(h, pageURL)
	}

	t.Run("drops_out_of_scope_and_excluded_when_display_out_scope_off", func(t *testing.T) {
		h, inScope := newScopedHeadless(t, false)
		rr := &output.Result{
			Request:  &navigation.Request{URL: pageURL},
			Response: makeResponse(t, pageURL, html),
		}

		results := h.performAdditionalAnalysis(rr, "", inScope)
		require.Len(t, results, 1)
		require.Equal(t, "https://example.com/in-scope", results[0].Request.URL)

		// Dropped URLs should not touch UniqueFilter.
		require.False(t, h.options.UniqueFilter.HasURL("found\x00"+h.dedupKey("", "https://external.test/out-of-scope")))
		require.False(t, h.options.UniqueFilter.HasURL("found\x00"+h.dedupKey("", "http://10.0.0.1/excluded")))
	})

	t.Run("keeps_out_of_scope_but_still_drops_excluded_when_display_out_scope_on", func(t *testing.T) {
		h, inScope := newScopedHeadless(t, true)
		rr := &output.Result{
			Request:  &navigation.Request{URL: pageURL},
			Response: makeResponse(t, pageURL, html),
		}

		// Browser navigation validator must remain strictly scoped even with -do.
		require.False(t, inScope("https://external.test/out-of-scope"))
		require.False(t, inScope("http://10.0.0.1/excluded"))

		results := h.performAdditionalAnalysis(rr, "", inScope)
		var got []string
		for _, r := range results {
			got = append(got, r.Request.URL)
		}
		require.ElementsMatch(t, []string{
			"https://example.com/in-scope",
			"https://external.test/out-of-scope",
		}, got)
		require.False(t, h.options.UniqueFilter.HasURL("found\x00"+h.dedupKey("", "http://10.0.0.1/excluded")))
		require.False(t, h.options.UniqueFilter.HasURL("found\x00"+h.dedupKey("", "https://external.test/out-of-scope")))
		require.True(t, h.options.UniqueFilter.HasURL("oos\x00"+h.dedupKey("", "https://external.test/out-of-scope")))
	})
}

func TestOutOfScopeDiscoveryDoesNotSuppressOtherSeed(t *testing.T) {
	h := newTestHeadless(t, false, false)
	writer := new(recordingWriter)
	h.options.OutputWriter = writer
	h.options.Options.DisplayOutScope = true
	sm, err := scope.NewManager(nil, nil, "rdn", false)
	require.NoError(t, err)
	np, err := networkpolicy.New(networkpolicy.Options{})
	require.NoError(t, err)
	h.options.ScopeManager = sm
	h.options.NetworkPolicy = np

	pageA := "https://a.test/"
	rrA := &output.Result{
		Request:  &navigation.Request{URL: pageA},
		Response: makeResponse(t, pageA, `<a href="https://b.test/x">X</a><a href="https://b.test/fetched">F</a>`),
	}
	resultsA := h.performAdditionalAnalysis(rrA, "", validateScopeFunc(h, pageA))
	require.Len(t, resultsA, 2)
	require.True(t, resultsA[0].Request.OutOfScope)
	h.writeUnfetched("", resultsA)
	require.ElementsMatch(t, []string{"https://b.test/x", "https://b.test/fetched"}, writer.urls)

	// A repeated out-of-scope discovery is still reported once.
	require.Empty(t, h.performAdditionalAnalysis(rrA, "", validateScopeFunc(h, pageA)))

	// The out-of-scope row must not consume the fetched keys of the URL.
	require.True(t, h.registerFetched("", "https://b.test/fetched"))

	// Another seed finding the URL in scope must still report it.
	pageB := "https://b.test/"
	rrB := &output.Result{
		Request:  &navigation.Request{URL: pageB},
		Response: makeResponse(t, pageB, `<a href="https://b.test/x">X</a>`),
	}
	inScopeB := validateScopeFunc(h, pageB)
	require.True(t, inScopeB("https://b.test/x"))
	resultsB := h.performAdditionalAnalysis(rrB, "", inScopeB)
	require.Len(t, resultsB, 1)
	require.False(t, resultsB[0].Request.OutOfScope)
	h.writeUnfetched("", resultsB)
	require.ElementsMatch(t, []string{"https://b.test/x", "https://b.test/fetched", "https://b.test/x"}, writer.urls)
}

func TestAdditionalAnalysisStillRunsForDuplicateRequests(t *testing.T) {
	h := newTestHeadless(t, false, false)

	// Simulate the browser fetching pages A and B.
	h.isUniqueURL("", "https://example.com/a")
	h.isUniqueURL("", "https://example.com/b")

	// Now the browser visits B. B is a duplicate, but its response body
	// contains a new URL C that we should still discover.
	html := `<html><body>
		<a href="https://example.com/c">New link</a>
	</body></html>`

	bURL := "https://example.com/b"
	rr := &output.Result{
		Request:  &navigation.Request{URL: bURL},
		Response: makeResponse(t, bURL, html),
	}

	// In the reordered callback, B is checked first (returns false = duplicate),
	// but additional analysis still runs.
	isUnique := h.isUniqueURL("", rr.Request.URL)
	require.False(t, isUnique, "B should be a duplicate")

	results := h.performAdditionalAnalysis(rr, "")

	var foundC bool
	for _, r := range results {
		if r.Request.URL == "https://example.com/c" {
			foundC = true
		}
	}
	require.True(t, foundC, "new URL C should be discovered even though B was a duplicate request")
}

func TestPerformAdditionalAnalysisHonorsParserOptions(t *testing.T) {
	h := newTestHeadless(t, false, false)
	h.options.Options.ScrapeJSResponses = true
	p := parser.NewResponseParser()
	p.InitWithOptions(&parser.Options{ScrapeJSResponses: true})
	h.options.Parser = p

	pageURL := "https://example.com/page"
	html := `<html><body><script>var cfg = {endpoint: "/api/inline_secret"};</script></body></html>`
	resp := makeResponse(t, pageURL, html)
	resp.Resp.StatusCode = http.StatusFound
	resp.Resp.Header = http.Header{"Location": []string{"/redirected"}}

	results := h.performAdditionalAnalysis(&output.Result{
		Request:  &navigation.Request{URL: pageURL},
		Response: resp,
	}, "")

	found := map[string]bool{}
	for _, r := range results {
		found[r.Request.URL] = true
	}
	require.True(t, found["https://example.com/api/inline_secret"], "-jc inline script endpoint not extracted, got %v", found)
	require.True(t, found["https://example.com/redirected"], "Location header not extracted, got %v", found)
}

func TestPerformAdditionalAnalysisNextBuildManifest(t *testing.T) {
	h := newTestHeadless(t, false, false)
	p := parser.NewResponseParser()
	p.InitWithOptions(&parser.Options{ScrapeJSResponses: true})
	h.options.Parser = p

	manifestURL := "https://cdn.example.net/_next/static/b1d/_buildManifest.js"
	body := `self.__BUILD_MANIFEST={"/":["static/chunks/pages/index-1.js"],"/admin":["static/chunks/pages/admin-2.js"]};`
	resp := makeResponse(t, manifestURL, body)
	resp.RootHostname = "example.com"
	results := h.performAdditionalAnalysis(&output.Result{
		Request:  &navigation.Request{URL: manifestURL},
		Response: resp,
	}, "")

	found := map[string]bool{}
	for _, r := range results {
		found[r.Request.URL] = true
	}
	require.True(t, found["https://cdn.example.net/_next/static/chunks/pages/admin-2.js"], "chunk should use the manifest host, got %v", found)
	require.False(t, found["https://cdn.example.net/admin"], "CDN manifest should not queue its routes on the CDN, got %v", found)
}

func TestIsUniqueURLSimilarityPerAgent(t *testing.T) {
	h := newTestHeadless(t, false, true)
	h.options.Options.FilterSimilarThreshold = 2
	h.pathTrie = utils.NewPathTrie(2)
	const anon, bob = "agent:anon|", "agent:bob|"

	// anon sees enough values to make the position of /item/N variable.
	for _, id := range []string{"alpha", "bravo", "charlie", "delta"} {
		h.isUniqueURL(anon, "https://example.com/item/"+id)
	}
	// bob has seen none, so his first two values stay apart, as in a crawl
	// as bob alone.
	require.True(t, h.isUniqueURL(bob, "https://example.com/item/echo"))
	require.True(t, h.isUniqueURL(bob, "https://example.com/item/foxtrot"), "the similarity of one identity must not reach another")
	require.NotSame(t, h.trieFor(anon), h.trieFor(bob))
	require.Same(t, h.pathTrie, h.trieFor(""), "a crawl as one identity keeps its trie")
}

func TestURLFingerprint(t *testing.T) {
	require.Nil(t, newTestHeadless(t, false, false).urlFingerprint(""), "-fsu off")

	h := newTestHeadless(t, false, true)
	h.options.Options.FilterSimilarThreshold = 2
	h.pathTrie = utils.NewPathTrie(2)

	fpSingle := h.urlFingerprint("")
	require.NotNil(t, fpSingle)
	require.Equal(t, fpSingle("http://example.com/p/1"), fpSingle("http://example.com/p/2"))

	// An identity's -fsu link trie must stay isolated from other identities.
	fpAnon := h.urlFingerprint("agent:anon|")
	fpBob := h.urlFingerprint("agent:bob|")
	for _, id := range []string{"alpha", "bravo", "charlie", "delta"} {
		fpAnon("https://example.com/item/" + id)
	}
	require.NotEqual(t, fpBob("https://example.com/item/echo"), fpBob("https://example.com/item/foxtrot"))
}

func TestAgentDiagnosticsDir(t *testing.T) {
	require.Empty(t, agentDiagnosticsDir("", 0, "anon"))
	d1 := agentDiagnosticsDir("/tmp/diag", 0, "anon")
	d2 := agentDiagnosticsDir("/tmp/diag", 1, "bob#2")
	d3 := agentDiagnosticsDir("/tmp/diag", 2, "../evil")
	require.Equal(t, filepath.Join("/tmp/diag", "1-anon"), d1)
	require.Equal(t, filepath.Join("/tmp/diag", "2-bob_2"), d2)
	require.Equal(t, filepath.Join("/tmp/diag", "3-___evil"), d3)
}

func TestDropCustomHeaders(t *testing.T) {
	headers := map[string]string{
		"Accept":        "text/html",
		"Authorization": "Bearer token",
		"Cookie":        "session=value; csrf=page",
		"X-Api-Key":     "key",
	}
	dropCustomHeaders(headers, map[string]string{
		"authorization": "Bearer token",
		"Cookie":        "session=value",
		"x-api-key":     "key",
	})
	require.Equal(t, map[string]string{"Accept": "text/html", "Cookie": "csrf=page"}, headers)

	onlyCustom := map[string]string{"Cookie": "a=1; b=2"}
	dropCustomHeaders(onlyCustom, map[string]string{"Cookie": "a=1;b=2"})
	require.Empty(t, onlyCustom)
}

func TestPageMaxTimeout(t *testing.T) {
	require.Equal(t, 30*time.Second, common.PageMaxTimeout(nil))
	require.Equal(t, 30*time.Second, common.PageMaxTimeout(&types.Options{Timeout: 0}))
	require.Equal(t, 30*time.Second, common.PageMaxTimeout(&types.Options{Timeout: -5}))
	require.Equal(t, 1*time.Second, common.PageMaxTimeout(&types.Options{Timeout: 1}))
	require.Equal(t, 10*time.Second, common.PageMaxTimeout(&types.Options{Timeout: 10}))
}
