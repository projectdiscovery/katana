package common

import (
	"net/http"
	"net/url"
	"regexp"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/stretchr/testify/require"
)

// a rule can name the port a url leaves out: the crawl still asks that port
func TestValidateNetworkPolicyMatchesTheDefaultPort(t *testing.T) {
	policy := &networkpolicy.NetworkPolicy{DenyRules: map[string]*regexp.Regexp{
		"port": regexp.MustCompile(`example\.com:443$`),
	}}

	require.False(t, ValidateNetworkPolicy(policy, "https://example.com/x"))
	require.True(t, ValidateNetworkPolicy(policy, "http://example.com/x"))

	ftpPolicy := &networkpolicy.NetworkPolicy{DenyRules: map[string]*regexp.Regexp{
		"port": regexp.MustCompile(`example\.com:21$`),
	}}
	require.False(t, ValidateNetworkPolicy(ftpPolicy, "ftp://example.com/x"))
	require.True(t, ValidateNetworkPolicy(ftpPolicy, "ftp://example.com:2121/x"))
}

// an in-scope rule that names the default port still holds for a url that
// leaves it out
func TestValidateScopeMatchesTheDefaultPort(t *testing.T) {
	scopeManager, err := scope.NewManager([]string{`example\.com:443`}, nil, "", false)
	require.NoError(t, err)
	shared := &Shared{Options: &types.CrawlerOptions{ScopeManager: scopeManager}}

	require.True(t, shared.ValidateScope("https://example.com/a", "example.com"))
	require.False(t, shared.ValidateScope("http://example.com/a", "example.com"))
}

// an exclusion that matched the url as written is not undone by the retry with
// the default port written out
func TestValidateScopeKeepsAnExclusion(t *testing.T) {
	scopeManager, err := scope.NewManager(nil, []string{`example\.com/logout`}, "", false)
	require.NoError(t, err)
	shared := &Shared{Options: &types.CrawlerOptions{ScopeManager: scopeManager}}

	require.False(t, shared.ValidateScope("https://example.com/logout", "example.com"))
	require.True(t, shared.ValidateScope("https://example.com/account", "example.com"))
}

// the redirect check reads the target with the same default port rules as the
// scope manager, so an out-of-scope rule naming the port rejects a target that
// leaves the port out
func TestRedirectCheckMatchesTheDefaultPortScope(t *testing.T) {
	scopeManager, err := scope.NewManager(nil, []string{`example\.com:443`}, "", true)
	require.NoError(t, err)
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	client, _, err := BuildHttpClient(dialer, &types.Options{Timeout: 5}, nil, nil, func(u *url.URL) bool {
		validated, err := scopeManager.Validate(u, "example.com")
		return err == nil && validated
	})
	require.NoError(t, err)

	req := &http.Request{URL: mustParseURL(t, "https://example.com/next"), Header: http.Header{}}
	err = client.HTTPClient.CheckRedirect(req, []*http.Request{{URL: mustParseURL(t, "https://example.com/start")}})
	require.ErrorIs(t, err, http.ErrUseLastResponse)

	// another port is not the default port, so the rule does not reject it
	req = &http.Request{URL: mustParseURL(t, "https://example.com:8443/next"), Header: http.Header{}}
	err = client.HTTPClient.CheckRedirect(req, []*http.Request{{URL: mustParseURL(t, "https://example.com/start")}})
	require.NoError(t, err)
}

// an exclusion that names the default port still excludes a link whose port the
// canonical form dropped, and a page the exclusion does not name is crawled
func TestEnqueueKeepsAnExclusionThatNamesTheDefaultPort(t *testing.T) {
	shared, writer := newTestShared(1)
	scopeManager, err := scope.NewManager(nil, []string{`example\.com:443/admin`}, "rdn", false)
	require.NoError(t, err)
	shared.Options.ScopeManager = scopeManager
	q, err := queue.New("depth-first")
	require.NoError(t, err)

	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/admin", Depth: 1, RootHostname: "example.com"})
	require.Equal(t, 0, q.Len(), "the url whose port the canonical form dropped was queued")

	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com:443/admin", Depth: 1, RootHostname: "example.com"})
	require.Equal(t, 0, q.Len(), "the url with the default port written out was queued")

	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/account", Depth: 1, RootHostname: "example.com"})
	require.Equal(t, 1, q.Len(), "a page the exclusion does not name was not queued")
	require.Empty(t, writer.results)
}
