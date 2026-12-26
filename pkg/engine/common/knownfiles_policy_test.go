package common

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/stretchr/testify/require"
)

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
