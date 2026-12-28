package runner

import (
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

// A scheme is case-insensitive, so an input pasted in capitals names the same
// URL as one written in lower case. It used to be refused by the parser and
// the crawl produced nothing while the run still exited 0.
func TestAddSchemeIfNotExistsFoldsTheSchemeCase(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"HTTP://example.com/a", "http://example.com/a"},
		{"HtTpS://example.com/a", "https://example.com/a"},
		{"HTTP://example.com", "http://example.com"},
		{"http://example.com/a", "http://example.com/a"},
		{"example.com/a", "https://example.com/a"},
	} {
		require.Equal(t, tc.want, addSchemeIfNotExists(tc.in), "input %q", tc.in)
	}
}

// The rest of the URL keeps its bytes, including a path segment that looks
// like a scheme or a port written the way the caller wrote it.
func TestLowerSchemeLeavesTheRestOfTheURLAlone(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"HTTP://Example.COM/A?B=C", "http://Example.COM/A?B=C"},
		{"/a:b/c", "/a:b/c"},
		{"a/b:c", "a/b:c"},
		{"example.com:8080/a", "example.com:8080/a"},
	} {
		require.Equal(t, tc.want, lowerScheme(tc.in), "input %q", tc.in)
	}
}

// A fragment is never requested, so an input that carries one is the same
// page as the input without it, and the reported URL should be the one that
// was fetched.
func TestAddSchemeIfNotExistsDropsTheFragment(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"http://example.com/#frag", "http://example.com/"},
		{"http://example.com/a#frag", "http://example.com/a"},
		{"example.com/a#frag", "https://example.com/a"},
		{"http://example.com/a", "http://example.com/a"},
	} {
		require.Equal(t, tc.want, addSchemeIfNotExists(tc.in), "input %q", tc.in)
	}
}

// An input copied out of a Windows file can start with a byte order mark and
// one copied out of a table can carry spaces; neither is part of the URL, and
// both used to end the run with no output and no message.
func TestAddSchemeIfNotExistsTrimsAnInputURL(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"\ufeffhttp://example.com/a", "http://example.com/a"},
		{"  http://example.com/a  ", "http://example.com/a"},
		{"\ufeffexample.com/a", "https://example.com/a"},
	} {
		require.Equal(t, tc.want, addSchemeIfNotExists(tc.in), "input %q", tc.in)
	}
}
