package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A -host-header entry is kept per host name, and a host name is the same name
// in any case and with or without the trailing dot an absolute name carries.
// A miss here silently drops the entry, and with it the session an
// authenticated crawl sends to that host.
func TestHostHeadersForSeesEveryFormOfTheHost(t *testing.T) {
	h, err := ParseHostHeaders([]string{"Example.COM=Cookie: session=1"})
	require.NoError(t, err)

	for _, target := range []string{
		"https://example.com/page",
		"https://example.com./page",
		"https://EXAMPLE.COM/page",
		"https://Example.Com.:8443/page",
	} {
		got := h.For(target)
		require.NotNil(t, got, "the entry was not found for %s", target)
		require.Equal(t, "session=1", got["Cookie"], "the entry carried the wrong value for %s", target)
	}

	require.Nil(t, h.For("https://example.com.evil/page"), "another host was given the entry")
	require.Nil(t, h.For("https://other.example/page"), "another host was given the entry")

	// an entry written as an absolute name is found for the plain name too
	absolute, err := ParseHostHeaders([]string{"example.com.=X-Session: abc"})
	require.NoError(t, err)
	require.NotNil(t, absolute.For("https://example.com/page"), "an entry written as an absolute name was not found for the plain name")
}
