package common

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
	"github.com/stretchr/testify/require"
)

// a robots.txt Location that reads as a path but names another host once its
// backslash is read as a slash is not followed: the scope is decided on the
// host the request is made to, not on the one it was written for
func TestKnownFilesRedirectToAnotherHostIsNotFollowed(t *testing.T) {
	var otherHits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /\n"))
	}))
	defer other.Close()
	// the same listener under another name, so the hop names a host outside the
	// crawl scope
	otherHost := "localhost:" + strings.TrimPrefix(other.URL, "http://127.0.0.1:")

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			http.Redirect(w, r, `/\`+otherHost+"/robots.txt", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	}))
	defer origin.Close()
	originHost := strings.TrimPrefix(origin.URL, "http://")

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	scopeManager, err := scope.NewManager([]string{originHost}, nil, "", false)
	require.NoError(t, err)

	shared, err := NewShared(&types.CrawlerOptions{
		Options: &types.Options{
			KnownFiles: "robotstxt",
			Timeout:    5,
		},
		Dialer:       dialer,
		ScopeManager: scopeManager,
	})
	require.NoError(t, err)

	_, _ = shared.KnownFiles.RequestWithContext(context.Background(), origin.URL+"/")

	require.Zero(t, otherHits.Load(), "the known-files client followed a redirect to a host outside the scope")
}
