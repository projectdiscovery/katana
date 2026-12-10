package hybrid

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestHybridDoesNotReportOutOfScopeRedirectBody: an in-scope URL that
// redirects to an out-of-scope host must not report the external host's body
// as the in-scope result. The standard engine stops at the redirect
// (#2132/#2133); the hybrid engine must not keep the external document
// either.
func TestHybridDoesNotReportOutOfScopeRedirectBody(t *testing.T) {
	var externalHits atomic.Int32
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalHits.Add(1)
		_, _ = fmt.Fprint(w, "<html><body>EXTERNAL-SECRET-BODY</body></html>")
	}))
	defer external.Close()
	externalURL := external.URL // http://127.0.0.1:port

	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/go">go</a></body></html>`)
		case "/go":
			w.Header().Set("Location", externalURL+"/landing")
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer seed.Close()
	// crawl the seed as "localhost" so the 127.0.0.1 target is out of scope
	// under the default -fs rdn rules
	seedURL := strings.Replace(seed.URL, "127.0.0.1", "localhost", 1)

	sink := &resultSink{}
	crawler := newHookTestCrawler(t, sink.add)
	crawler.Options.Options.MaxDepth = 3
	defer func() { crawler.Options.Options.MaxDepth = 1 }()

	err := crawler.Crawl(seedURL + "/")
	require.NoError(t, err)

	for _, r := range sink.results {
		require.NotContains(t, r.Response.Body, "EXTERNAL-SECRET-BODY",
			"out-of-scope redirect target body reported for %s", r.Request.URL)
	}
	require.Equal(t, int32(0), externalHits.Load(),
		"out-of-scope redirect target was requested by the browser")
}

// TestHybridFollowsInScopeRedirect: a redirect that stays in scope must be
// followed as before, and the final body reported.
func TestHybridFollowsInScopeRedirect(t *testing.T) {
	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/go">go</a></body></html>`)
		case "/go":
			w.Header().Set("Location", "/landing")
			w.WriteHeader(http.StatusFound)
		case "/landing":
			_, _ = fmt.Fprint(w, "<html><body>IN-SCOPE-LANDING</body></html>")
		}
	}))
	defer seed.Close()

	sink := &resultSink{}
	crawler := newHookTestCrawler(t, sink.add)
	crawler.Options.Options.MaxDepth = 3
	defer func() { crawler.Options.Options.MaxDepth = 1 }()

	err := crawler.Crawl(seed.URL + "/")
	require.NoError(t, err)

	found := false
	for _, r := range sink.results {
		if strings.Contains(r.Response.Body, "IN-SCOPE-LANDING") {
			found = true
		}
	}
	require.True(t, found, "in-scope redirect target body was not reported")
}

// TestHybridListsOutOfScopeRedirectTarget: with -do the out-of-scope redirect
// target is still listed as out of scope, even though the browser is not
// allowed to request it. The redirect response is parsed like any other, so the
// Location header parser runs.
func TestHybridListsOutOfScopeRedirectTarget(t *testing.T) {
	var externalHits atomic.Int32
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		externalHits.Add(1)
		_, _ = fmt.Fprint(w, "<html><body>EXTERNAL-SECRET-BODY</body></html>")
	}))
	defer external.Close()
	target := external.URL + "/landing"

	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/go">go</a></body></html>`)
		case "/go":
			w.Header().Set("Location", target)
			w.WriteHeader(http.StatusFound)
		}
	}))
	defer seed.Close()
	seedURL := strings.Replace(seed.URL, "127.0.0.1", "localhost", 1)

	sink := &resultSink{}
	crawler := newHookTestCrawler(t, sink.add)
	crawler.Options.Options.MaxDepth = 3
	crawler.Options.Options.DisplayOutScope = true
	defer func() {
		crawler.Options.Options.MaxDepth = 1
		crawler.Options.Options.DisplayOutScope = false
	}()

	require.NoError(t, crawler.Crawl(seedURL+"/"))

	listed := false
	for _, r := range sink.results {
		if r.Request != nil && r.Request.URL == target && r.Error == "out of scope" {
			listed = true
		}
	}
	require.True(t, listed, "out-of-scope redirect target was not listed with -do")
	require.Equal(t, int32(0), externalHits.Load(), "out-of-scope redirect target was requested by the browser")
}

// crawlOutOfScopeRedirect crawls a seed whose /go answers with a redirect to an
// out-of-scope host, built by redirectHeaders, and returns the results plus the
// number of requests the external host saw.
func crawlOutOfScopeRedirect(t *testing.T, redirectHeaders func(w http.ResponseWriter, target string)) (target string, sink *resultSink, externalHits int32) {
	t.Helper()
	var hits atomic.Int32
	external := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = fmt.Fprint(w, "<html><body>EXTERNAL-SECRET-BODY</body></html>")
	}))
	t.Cleanup(external.Close)
	target = external.URL + "/landing"

	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/go">go</a></body></html>`)
		case "/go":
			redirectHeaders(w, target)
			w.WriteHeader(http.StatusFound)
		}
	}))
	t.Cleanup(seed.Close)
	seedURL := strings.Replace(seed.URL, "127.0.0.1", "localhost", 1)

	sink = &resultSink{}
	crawler := newHookTestCrawler(t, sink.add)
	crawler.Options.Options.MaxDepth = 3
	crawler.Options.Options.DisplayOutScope = true
	defer func() {
		crawler.Options.Options.MaxDepth = 1
		crawler.Options.Options.DisplayOutScope = false
	}()
	require.NoError(t, crawler.Crawl(seedURL+"/"))
	return target, sink, hits.Load()
}

func listedOutOfScope(sink *resultSink, target string) bool {
	sink.mu.Lock()
	defer sink.mu.Unlock()
	for _, r := range sink.results {
		if r.Request != nil && r.Request.URL == target && r.Error == "out of scope" {
			return true
		}
	}
	return false
}

// A redirect that declares an event-stream body must be scope checked before
// the streaming shortcut lets the browser follow it.
func TestHybridOutOfScopeRedirectWithEventStreamContentType(t *testing.T) {
	target, sink, hits := crawlOutOfScopeRedirect(t, func(w http.ResponseWriter, target string) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Location", target)
	})
	require.Equal(t, int32(0), hits, "out-of-scope redirect target was requested by the browser")
	require.True(t, listedOutOfScope(sink, target), "out-of-scope redirect target was not listed with -do")
}

// A lower-case location header must still be found by the Location parser.
func TestHybridOutOfScopeRedirectWithLowerCaseLocation(t *testing.T) {
	target, sink, hits := crawlOutOfScopeRedirect(t, func(w http.ResponseWriter, target string) {
		w.Header()["location"] = []string{target}
	})
	require.Equal(t, int32(0), hits, "out-of-scope redirect target was requested by the browser")
	require.True(t, listedOutOfScope(sink, target), "out-of-scope redirect target was not listed with -do")
}

// The blocked redirect keeps its request and response dumps, so stored
// responses show the request, the 302 status and the headers.
func TestHybridOutOfScopeRedirectKeepsRaw(t *testing.T) {
	_, sink, _ := crawlOutOfScopeRedirect(t, func(w http.ResponseWriter, target string) {
		w.Header().Set("Location", target)
	})
	sink.mu.Lock()
	defer sink.mu.Unlock()
	found := false
	for _, r := range sink.results {
		if r.Request == nil || r.Response == nil || !strings.HasSuffix(r.Request.URL, "/go") || r.Response.StatusCode != http.StatusFound {
			continue
		}
		found = true
		require.Contains(t, r.Request.Raw, "GET /go", "request raw is empty")
		require.Contains(t, r.Response.Raw, "302", "response raw is empty")
		require.Contains(t, r.Response.Raw, "Location:", "response raw has no headers")
	}
	require.True(t, found, "redirect response was not reported")
}
