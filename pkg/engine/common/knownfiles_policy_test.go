package common

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/engine/parser/files"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A seed the network policy denies is never requested, so its known files must
// not be requested either. The CLI filters seeds before the crawl, so this is
// the library entry point, which does not.
func TestCrawlSessionDoesNotReadKnownFilesOfADeniedSeed(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("User-agent: *\n"))
	}))
	defer seed.Close()

	seedURL, err := url.Parse(seed.URL)
	require.NoError(t, err)

	shared, _ := newTestShared(3)
	shared.Options.Options.Timeout = 5
	shared.Options.Options.BodyReadSize = math.MaxInt
	shared.Options.NetworkPolicy = newExcludePolicy(t, seedURL.Host)

	shared.KnownFiles = files.New(retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), "robotstxt")
	shared.KnownFiles.SetMaxBodySize(math.MaxInt)
	shared.KnownFiles.SetRequestLimiter(shared.waitKnownFilesSlot)

	session, err := shared.NewCrawlSessionWithURL(seed.URL)
	require.NoError(t, err)
	defer session.Close()

	mu.Lock()
	requested := append([]string(nil), paths...)
	mu.Unlock()
	require.Empty(t, requested, "a denied seed is not asked for its known files")
}

// A seed that an in-scope regex does not match is still crawled, so its known
// files are still read: -cs filters the urls a page leads to, not the seed the
// caller named.
func TestCrawlSessionReadsKnownFilesOfASeedOutsideTheScopeRegex(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("User-agent: *\n"))
	}))
	defer seed.Close()

	shared, _ := newTestShared(3)
	shared.Options.Options.Timeout = 5
	shared.Options.Options.BodyReadSize = math.MaxInt
	// the seed does not match this regex, which only filters discovered urls
	scopeManager, err := scope.NewManager([]string{"login"}, nil, "", false)
	require.NoError(t, err)
	shared.Options.ScopeManager = scopeManager

	shared.KnownFiles = files.New(retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), "robotstxt")
	shared.KnownFiles.SetMaxBodySize(math.MaxInt)
	shared.KnownFiles.SetRequestLimiter(shared.waitKnownFilesSlot)

	session, err := shared.NewCrawlSessionWithURL(seed.URL)
	require.NoError(t, err)
	defer session.Close()

	mu.Lock()
	requested := append([]string(nil), paths...)
	mu.Unlock()
	require.Contains(t, requested, "/robots.txt", "the known files of the seed are read")
}

// a host the user excluded is not asked for its sitemap, even when a sitemap
// index of another host names it
func TestKnownFilesRespectTheExcludePolicy(t *testing.T) {
	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		_, _ = w.Write([]byte(`<?xml version="1.0"?><urlset><url><loc>/page</loc></url></urlset>`))
	}))
	defer other.Close()
	otherHost := strings.TrimPrefix(other.URL, "http://")

	// a sitemap of an allowed host named by the same index: its entry is
	// followed, so a validator that rejected every nested sitemap fails here
	var allowedHits atomic.Int32
	allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?><urlset><url><loc>/page</loc></url></urlset>`))
	}))
	defer allowed.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		_, _ = w.Write([]byte(`<?xml version="1.0"?><sitemapindex>` +
			`<sitemap><loc>` + allowed.URL + `/sitemap.xml</loc></sitemap>` +
			`<sitemap><loc>` + other.URL + `/sitemap.xml</loc></sitemap>` +
			`</sitemapindex>`))
	}))
	defer origin.Close()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	scopeManager, err := scope.NewManager(nil, nil, "", true)
	require.NoError(t, err)

	shared, err := NewShared(&types.CrawlerOptions{
		Options: &types.Options{
			KnownFiles: "sitemapxml",
			NoScope:    true,
			Timeout:    5,
		},
		Dialer:       dialer,
		ScopeManager: scopeManager,
		NetworkPolicy: &networkpolicy.NetworkPolicy{
			DenyRules: map[string]*regexp.Regexp{"excluded": regexp.MustCompile(regexp.QuoteMeta(otherHost))},
		},
	})
	require.NoError(t, err)

	requests, err := shared.KnownFiles.RequestWithContext(context.Background(), origin.URL+"/")
	require.NoError(t, err)

	require.EqualValues(t, 1, allowedHits.Load(), "the sitemap of an allowed host was not read")
	require.Zero(t, otherHits.Load(), "the excluded host was asked for its sitemap")
	// the allowed sitemap is not only fetched but parsed: its page is what the
	// crawl gets out of the known-files pass, so a validator that let the request
	// through and dropped the result fails here
	require.NotEmpty(t, requests, "the allowed sitemap produced no request to crawl")
	var found bool
	for _, request := range requests {
		if strings.Contains(request.URL, "/page") {
			found = true
			break
		}
	}
	require.True(t, found, "the page named by the allowed sitemap was not returned")
}
