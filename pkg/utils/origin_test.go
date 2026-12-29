package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSameOrigin(t *testing.T) {
	require.True(t, SameOrigin("https://a.test/", "https://a.test/path"))
	require.True(t, SameOrigin("https://a.test/", "https://a.test:443/path"))
	require.True(t, SameOrigin("https://a.test/", "https://a.test:0443/path"))
	require.True(t, SameOrigin("http://127.0.0.1:08080/", "http://127.0.0.1:8080/static/app.js"))
	require.False(t, SameOrigin("http://127.0.0.1:08080/", "http://127.0.0.1:8081/static/app.js"))
	require.False(t, SameOrigin("https://a.test/", "https://a.test:8443/path"))
	require.False(t, SameOrigin("https://a.test/", "http://a.test/path"))
	require.False(t, SameOrigin("https://a.test/", "https://b.test/path"))
	require.False(t, SameOrigin("", "https://a.test/"))
}

// A host name written as an absolute one, or in another case, is the same host,
// so a request to it is a request to the same origin. The headless crawler
// decides whether the user's -H headers go with a request from this answer, so a
// miss here strips them from the target's own API calls.
func TestSameOriginSeesOneHostThroughItsForms(t *testing.T) {
	const root = "https://example.com/"

	for _, req := range []string{
		"https://example.com/api",
		"https://example.com./api",
		"https://EXAMPLE.com/api",
		"https://example.com.:443/api",
		"https://example.com:0443/api",
	} {
		require.True(t, SameOrigin(root, req), "SameOrigin did not see %q as the same origin as the root URL", req)
	}

	for _, req := range []string{
		"https://example.com.evil/api",
		"https://example.com:8443/api",
		"http://example.com/api",
		"https://other.example/api",
	} {
		require.False(t, SameOrigin(root, req), "SameOrigin read %q as the same origin as the root URL", req)
	}

	// the websocket schemes carry their own default ports
	require.True(t, SameOrigin("wss://example.com/socket", "wss://example.com./socket"), "a websocket to the absolute name of the host was not the same origin")
}
