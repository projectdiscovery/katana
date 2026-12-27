package navigation

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCanonicalURL(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"host case", "http://EXAMPLE.COM/x", "http://example.com/x"},
		{"scheme case", "HTTPS://example.com/x", "https://example.com/x"},
		{"scheme and host case", "HTTP://Example.Com/Path", "http://example.com/Path"},
		{"trailing dot kept", "http://example.com./x", "http://example.com./x"},
		{"http default port", "http://example.com:80/x", "http://example.com/x"},
		{"https default port", "https://example.com:443/x", "https://example.com/x"},
		{"ws default port", "ws://example.com:80/socket", "ws://example.com/socket"},
		{"wss default port", "wss://example.com:443/socket", "wss://example.com/socket"},
		{"ftp default port", "ftp://example.com:21/x", "ftp://example.com/x"},
		{"other port kept", "https://example.com:8443/x", "https://example.com:8443/x"},
		{"default port with leading zero", "http://example.com:080/x", "http://example.com/x"},
		{"https default port with leading zeros", "https://example.com:00443/x", "https://example.com/x"},
		{"other port with leading zero", "http://example.com:08080/x", "http://example.com:8080/x"},
		{"port zero", "http://example.com:000/x", "http://example.com:0/x"},
		{"empty port", "http://example.com:/x", "http://example.com/x"},
		{"ipv6 default port", "http://[::1]:80/x", "http://[::1]/x"},
		{"ipv6 expanded", "http://[0:0:0:0:0:0:0:1]/x", "http://[::1]/x"},
		{"ipv6 upper case", "http://[::FFFF]/x", "http://[::ffff]/x"},
		{"ipv6 other port kept", "http://[::1]:8080/x", "http://[::1]:8080/x"},
		{"ipv6 zone keeps its escape", "http://[fe80::1%25eth0]/x", "http://[fe80::1%25eth0]/x"},
		{"host in another script kept", "http://İ.example/x", "http://İ.example/x"},
		{"userinfo kept", "http://user:pass@EXAMPLE.COM:80/x", "http://user:pass@example.com/x"},
		{"backslash path", `http://example.com\dup\page`, "http://example.com/dup/page"},
		{"backslash authority", `http://example.com\`, "http://example.com/"},
		{"backslash before query", `http://example.com/a\b?x=\y`, `http://example.com/a/b?x=\y`},
		{"encoded dot segment", "http://example.com/a/%2e%2e/dup/page", "http://example.com/dup/page"},
		{"encoded dot segment upper", "http://example.com/a/%2E%2E/dup", "http://example.com/dup"},
		{"mixed dot segment", "http://example.com/a/b/%2e./c", "http://example.com/a/c"},
		{"plain dot segments", "http://example.com/a/./b/../c", "http://example.com/a/c"},
		{"double dot at end", "http://example.com/a/..", "http://example.com/"},
		{"single dot at end", "http://example.com/a/.", "http://example.com/a/"},
		{"empty path", "http://example.com", "http://example.com/"},
		{"empty path with query", "http://example.com?a=1", "http://example.com/?a=1"},
		{"query kept byte for byte", "http://example.com/p?b=2&a=%2E%2E", "http://example.com/p?b=2&a=%2E%2E"},
		{"empty query kept", "http://example.com/p?", "http://example.com/p?"},
		{"fragment kept", "http://example.com/p#Frag", "http://example.com/p#Frag"},
		{"double slash path kept", "http://example.com//a", "http://example.com//a"},
		{"encoded slash stays in its segment", "http://example.com/a%2Fb/c", "http://example.com/a%2Fb/c"},
		{"non special scheme untouched", "ssh://Host.example/x/../y", "ssh://Host.example/x/../y"},
		{"file url untouched", "file:///etc/passwd", "file:///etc/passwd"},
		{"opaque url untouched", "mailto:Someone@Example.com", "mailto:Someone@Example.com"},
		{"invalid escape untouched", "http://example.com/%zz", "http://example.com/%zz"},
		{"invalid escape keeps its backslashes", `http://example.com/a\b/%zz`, `http://example.com/a\b/%zz`},
		{"empty", "", ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got := CanonicalURL(test.raw)
			require.Equal(t, test.want, got)
			require.Equal(t, got, CanonicalURL(got), "canonical url must be stable")
		})
	}
}

func TestDocumentURLCanonical(t *testing.T) {
	base, err := url.Parse("http://example.com/a/b/page.html")
	require.NoError(t, err)
	resp := Response{Resp: &http.Response{Request: &http.Request{URL: base}}}

	require.Equal(t, "http://example.com/a/b/target", resp.DocumentURL("/a/b/target"))
	require.Equal(t, "http://example.com/a/target", resp.DocumentURL("../target"))
	require.Equal(t, "http://example.com/a/target", resp.DocumentURL("/a/b/%2e%2e/target"))
	require.Equal(t, "http://example.com/target", resp.DocumentURL(`\target`))
	require.Equal(t, "http://example.com/a/b/page.html?q=1", resp.DocumentURL("?q=1"))
	require.Equal(t, "", resp.DocumentURL("#frag"))
	require.Equal(t, "mailto:a\\b", resp.DocumentURL(`mailto:a\b`))
	require.Equal(t, "mailto:user@example.com", resp.DocumentURL("mailto:user@example.com"))
	require.Equal(t, "ssh://Host.example/a%5Cb", resp.DocumentURL(`ssh://Host.example/a\b`))
	require.Equal(t, "https://example.com/dup/page", resp.DocumentURL(`https://EXAMPLE.COM\dup\page`))
}

func TestScriptURLCanonical(t *testing.T) {
	base, err := url.Parse("http://example.com/a/b/page.html")
	require.NoError(t, err)
	resp := Response{Resp: &http.Response{Request: &http.Request{URL: base}}}

	require.Equal(t, "http://example.com/js/app.js", resp.ScriptURL(`\js\app.js`))
	require.Equal(t, "http://example.com/app.js", resp.ScriptURL("/a/%2e%2e/app.js"))
	require.Equal(t, "http://example.com/app.js", resp.ScriptURL("HTTP://EXAMPLE.COM:080/app.js"))
}

// an encoded dot segment in a reference is resolved in order with the literal
// ones around it, the way a browser resolves them
func TestDocumentURLResolvesEncodedDotSegmentsInOrder(t *testing.T) {
	base, err := url.Parse("http://h/a/b/c")
	require.NoError(t, err)
	resp := Response{Resp: &http.Response{Request: &http.Request{URL: base}}}

	require.Equal(t, "http://h/x", resp.DocumentURL("%2e%2e/../x"))
	require.Equal(t, "http://h/a/y", resp.DocumentURL("x/%2e%2e/../y"))
	require.Equal(t, "http://h/a/x", resp.DocumentURL("../x"))
	require.Equal(t, "http://h/a/x", resp.DocumentURL("%2E%2E/x"))
	require.Equal(t, "http://h/a/b/x?q=%2e%2e", resp.DocumentURL("x?q=%2e%2e"))
}

// a dot segment is read only for a scheme where it separates a path: an ssh: or
// mailto: reference keeps its encoded segments
func TestResolveReferenceKeepsNonSpecialSchemes(t *testing.T) {
	base, err := url.Parse("http://h/a/b/c")
	require.NoError(t, err)

	require.Equal(t, "ssh://Host/a/%2e%2e/x", ResolveReference(base, "ssh://Host/a/%2e%2e/x"))
	require.Equal(t, "mailto:a/%2e%2e/x", ResolveReference(base, "mailto:a/%2e%2e/x"))
	require.Equal(t, "http://h/x", ResolveReference(base, "%2e%2e/../x"))
	require.Equal(t, "http://h/x", ResolveReference(base, `%2e%2e\../x`))
}

// a reference whose query needed encoding and one whose query was already
// encoded are one URL, host and all
func TestScriptURLCanonicalAfterQueryEncoding(t *testing.T) {
	base, err := url.Parse("http://İ.example/")
	require.NoError(t, err)
	resp := Response{Resp: &http.Response{Request: &http.Request{URL: base}}}

	require.Equal(t,
		resp.ScriptURL("/x?q=%C3%A9"),
		resp.ScriptURL("/x?q=é"),
		"an encoded and a plain query name one URL")
}

// a reference that names nothing once it is cleaned is the page's own URL, as a
// browser reads it
func TestResolveReferenceEmptyIsTheBase(t *testing.T) {
	base, err := url.Parse("http://h/target/")
	require.NoError(t, err)
	require.Equal(t, "http://h/target/", ResolveReference(base, " "))
	require.Equal(t, "http://h/target/", ResolveReference(base, ""))
	require.Equal(t, "", ResolveReference(base, "#frag"), "a fragment is not requested")
}
