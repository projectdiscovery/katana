package headless

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/stretchr/testify/require"
)

// The -exclude policy is consulted for every URL the browser is asked to
// visit. With only the runner's seed check, a page that links to an excluded
// host is still visited in headless mode.
func TestScopeValidatorAppliesExcludePolicy(t *testing.T) {
	np, err := networkpolicy.New(networkpolicy.Options{DenyList: []string{"10.0.0.1"}})
	require.NoError(t, err)

	h := &Headless{options: &types.CrawlerOptions{
		Options:       &types.Options{},
		NetworkPolicy: np,
	}}

	validator := validateScopeFunc(h, "https://example.com")
	require.False(t, validator("http://10.0.0.1/admin"), "a host the policy excludes is not visited")
	require.True(t, validator("https://example.com/page"))
}

// Without -exclude the validator keeps its scope-only behavior.
func TestScopeValidatorWithoutExcludePolicy(t *testing.T) {
	h := &Headless{options: &types.CrawlerOptions{Options: &types.Options{}}}

	validator := validateScopeFunc(h, "https://example.com")
	require.True(t, validator("http://10.0.0.1/admin"))
}

// -exclude matches the host (with port), not the URL path.
func TestScopeValidatorExcludeMatchesHostNotPath(t *testing.T) {
	np, err := networkpolicy.New(networkpolicy.Options{DenyList: []string{"admin"}})
	require.NoError(t, err)

	h := &Headless{options: &types.CrawlerOptions{
		Options:       &types.Options{},
		NetworkPolicy: np,
	}}

	validator := validateScopeFunc(h, "http://127.0.0.1:8000")
	require.True(t, validator("http://127.0.0.1:8000/admin/panel"))
	require.False(t, validator("http://admin.example.com/page"))
}
