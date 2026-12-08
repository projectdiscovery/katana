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
