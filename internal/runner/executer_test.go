package runner

import (
	"strings"
	"testing"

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
// normalized, and one written in ASCII holds for a target given in its own script
func TestDedupeTargetsAsksThePolicyAboutBothSpellings(t *testing.T) {
	excluded := func(target string) bool {
		return !strings.Contains(target, "例子") && !strings.Contains(target, "xn--fsqu00a")
	}
	targets := dedupeTargets([]string{"https://例子.中国/x", "example.com/y"}, excluded)
	require.Equal(t, []string{"https://example.com/y"}, targets)

	targets = dedupeTargets([]string{"https://xn--fsqu00a.xn--fiqs8s/x", "example.com/y"}, excluded)
	require.Equal(t, []string{"https://example.com/y"}, targets)
}
