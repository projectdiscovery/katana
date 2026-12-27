package common

import (
	"regexp"
	"testing"

	"github.com/projectdiscovery/katana/pkg/types"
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
