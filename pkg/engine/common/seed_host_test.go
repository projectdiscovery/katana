package common

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/stretchr/testify/require"
)

// the seed is requested in the canonical spelling of its host, so the host
// net/http compares a hop with is the host the hop is resolved to
func TestCanonicalSeedURLWritesTheHostInItsCanonicalForm(t *testing.T) {
	tests := map[string]string{
		"http://[2001:db8:0:0:0:0:0:1]:8080/dir/?a=1": "http://[2001:db8::1]:8080/dir/?a=1",
		"http://[2001:db8::1]:8080/dir/":              "http://[2001:db8::1]:8080/dir/",
		"https://Example.COM/Dir/":                    "https://example.com/Dir/",
		"https://example.com:443/dir/":                "https://example.com/dir/",
		"https://example.com/dir/?a=1&b=2":            "https://example.com/dir/?a=1&b=2",
	}
	for in, want := range tests {
		require.Equal(t, want, canonicalSeedURL(in), "input %q", in)
	}
}

// the root request carries the canonical host, so net/http compares the hops
// against the same spelling it resolves them to
func TestCrawlSessionRequestsTheSeedInItsCanonicalHost(t *testing.T) {
	shared, _ := newTestShared(1)

	session, err := shared.NewCrawlSessionWithURL("http://[2001:db8:0:0:0:0:0:1]:8080/dir/")
	require.NoError(t, err)

	item := <-session.Queue.Pop()
	require.NotNil(t, item)
	request, ok := item.(*navigation.Request)
	require.True(t, ok)
	require.Equal(t, "http://[2001:db8::1]:8080/dir/", request.URL)
}
