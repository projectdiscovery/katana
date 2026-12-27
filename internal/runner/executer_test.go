package runner

import (
	"regexp"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/stretchr/testify/require"
)

func TestAddSchemeIfNotExists(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"https://example.com", "https://example.com"},
		{"http://example.com", "http://example.com"},
		{"example.com", "https://example.com"},
		{"example.com:8080", "http://example.com:8080"},
		{"httpbin.org", "https://httpbin.org"},
		{"httpbin.org:80", "http://httpbin.org:80"},
		{"https-proxy.example.com/login", "https://https-proxy.example.com/login"},
		{"httpbin.org/proxy/https://example.com", "https://httpbin.org/proxy/https://example.com"},
		{"example.com:8080/redirect/http://example.org", "http://example.com:8080/redirect/http://example.org"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			require.Equal(t, tt.want, addSchemeIfNotExists(tt.input))
		})
	}
}

// a target whose host is written in its own script is requested in the ASCII
// form a resolver knows
func TestAddSchemeIfNotExistsWritesAnInternationalizedHostInASCII(t *testing.T) {
	require.Equal(t, "https://xn--fsqu00a.xn--fiqs8s/path", addSchemeIfNotExists("例子.中国/path"))
	require.Equal(t, "https://xn--fsqu00a.xn--fiqs8s", addSchemeIfNotExists("例子.中国"))
	require.Equal(t, "https://example.com/path", addSchemeIfNotExists("example.com/path"))
	require.Equal(t, "http://example.com:80/path", addSchemeIfNotExists("example.com:80/path"))
}

// two targets that differ only in the spelling of an internationalized host are
// one target, and a host written as an escape is the same host
func TestDedupeTargetsCollapsesAnInternationalizedHost(t *testing.T) {
	targets := dedupeTargets([]string{
		"https://例子.中国/x",
		"https://xn--fsqu00a.xn--fiqs8s/x",
		"https://%E4%BE%8B%E5%AD%90.%E4%B8%AD%E5%9B%BD/x",
		"example.com/x",
		"example.com/y",
	}, nil)
	require.Equal(t, []string{
		"https://xn--fsqu00a.xn--fiqs8s/x",
		"https://example.com/x",
		"https://example.com/y",
	}, targets)
}

// an exclusion written in the host's own script still holds after the target is
// normalized, and one written in ASCII holds for a target given in its own
// script: each rule names only the spelling the target does not use
func TestDedupeTargetsAsksThePolicyAboutBothSpellings(t *testing.T) {
	asciiOnly := &networkpolicy.NetworkPolicy{DenyRules: map[string]*regexp.Regexp{
		"ascii": regexp.MustCompile(`xn--fsqu00a\.xn--fiqs8s`),
	}}
	ownScriptOnly := &networkpolicy.NetworkPolicy{DenyRules: map[string]*regexp.Regexp{
		"own": regexp.MustCompile(`例子\.中国`),
	}}
	allowed := func(policy *networkpolicy.NetworkPolicy) func(string) bool {
		return func(target string) bool {
			return policy.Validate(target) && common.ValidateNetworkPolicy(policy, addSchemeIfNotExists(target))
		}
	}

	// a target in its own script, excluded by a rule written in ASCII
	targets := dedupeTargets([]string{"https://例子.中国/x", "example.com/y"}, allowed(asciiOnly))
	require.Equal(t, []string{"https://example.com/y"}, targets)

	// a target in ASCII, excluded by a rule written in its own script
	targets = dedupeTargets([]string{"https://xn--fsqu00a.xn--fiqs8s/x", "example.com/y"}, allowed(ownScriptOnly))
	require.Equal(t, []string{"https://example.com/y"}, targets)
}
