package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The rel of a link-value says what the target is for, so it is read with the
// target: a connection hint is not a resource the page fetches.
func TestParseLinkTagValues(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value string
		want  []LinkValue
	}{
		{
			name:  "quoted rel",
			value: `<https://cdn.example.com>; rel="preconnect"`,
			want:  []LinkValue{{Target: "https://cdn.example.com", Rel: "preconnect"}},
		},
		{
			name:  "unquoted rel",
			value: `</style.css>; rel=preload; as=style`,
			want:  []LinkValue{{Target: "/style.css", Rel: "preload"}},
		},
		{
			name:  "no rel",
			value: `</next>`,
			want:  []LinkValue{{Target: "/next"}},
		},
		{
			name:  "several link-values",
			value: `</a>; rel="preconnect", </b>; rel=next, </c>`,
			want: []LinkValue{
				{Target: "/a", Rel: "preconnect"},
				{Target: "/b", Rel: "next"},
				{Target: "/c"},
			},
		},
		{
			name:  "comma inside a quoted parameter",
			value: `</a>; title="one, two"; rel="preconnect"`,
			want:  []LinkValue{{Target: "/a", Rel: "preconnect"}},
		},
		{
			name:  "empty target",
			value: `<>; rel="preconnect"`,
			want:  []LinkValue{{Rel: "preconnect"}},
		},
		{
			// the header does not define a second rel, so the first one stands
			name:  "first rel wins",
			value: `</a>; rel=preconnect; rel=preload`,
			want:  []LinkValue{{Target: "/a", Rel: "preconnect"}},
		},
		{
			name:  "first rel wins, quoted first",
			value: `</a>; rel="preconnect"; rel="preload"`,
			want:  []LinkValue{{Target: "/a", Rel: "preconnect"}},
		},
		{
			// an empty first rel is still the rel a reader takes, so the
			// second rel does not make the target a connection hint
			name:  "empty first rel wins",
			value: `</a>; rel=""; rel=preconnect`,
			want:  []LinkValue{{Target: "/a"}},
		},
		{
			name:  "empty unquoted first rel wins",
			value: `</a>; rel=; rel=preconnect`,
			want:  []LinkValue{{Target: "/a"}},
		},
		{
			// a quoted-pair keeps the byte the backslash escaped
			name:  "quoted pair",
			value: `</a>; rel="pre\connect"`,
			want:  []LinkValue{{Target: "/a", Rel: "preconnect"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, ParseLinkTagValues(tc.value))
			// the targets are the same ones the plain parser returns
			targets := make([]string, 0, len(tc.want))
			for _, link := range tc.want {
				targets = append(targets, link.Target)
			}
			require.Equal(t, targets, ParseLinkTag(tc.value))
		})
	}
}

func TestParseLinkTag(t *testing.T) {
	header := "<https://api.github.com/user/58276/repos?page=2>; rel=\"next\"," +
		"<https://api.github.com/user/58276/repos?page=10>; rel=\"last\""

	values := ParseLinkTag(header)
	require.ElementsMatch(t, []string{"https://api.github.com/user/58276/repos?page=2", "https://api.github.com/user/58276/repos?page=10"}, values, "could not parse correct links")
}

func TestParseLinkTagRFC8288(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   []string
	}{
		{"comma in target", `<https://a.com/p?x=1,2>; rel="next", </b>; rel="prev"`, []string{"https://a.com/p?x=1,2", "/b"}},
		{"semicolon in target", `</p;jsessionid=1>; rel="next"`, []string{"/p;jsessionid=1"}},
		{"comma in quoted param", `</a>; title="one, two"; rel="x", </b>`, []string{"/a", "/b"}},
		{"escaped quote in param", `</a>; title="say \"hi, there\""; rel="x", </b>`, []string{"/a", "/b"}},
		{"spaces around target", `< /a >; rel="x"`, []string{"/a"}},
		{"no target", `rel="next"`, []string{}},
		{"unterminated target", `</a`, []string{}},
		{"empty", ``, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, ParseLinkTag(tt.header))
		})
	}
}

func TestParseRefreshTag(t *testing.T) {
	header := "999; url=/test/headers/refresh.found"

	values := ParseRefreshTag(header)
	require.Equal(t, "/test/headers/refresh.found", values, "could not parse correct links")

	tests := []struct {
		header   string
		expected string
	}{
		{header: "0; URL=/upper", expected: "/upper"},
		{header: "0;Url=/mixed", expected: "/mixed"},
		{header: "5; url = /spaced", expected: "/spaced"},
		{header: "0; url='/single-quoted'", expected: "/single-quoted"},
		{header: `0; url="/double-quoted"`, expected: "/double-quoted"},
		{header: "0; url=/login?url=/home", expected: "/login?url=/home"},
		{header: "0; url=", expected: ""},
		{header: "10", expected: ""},
		// the keyword is only recognised right after the time, so these
		// are plain targets, as in the WHATWG refresh parsing
		{header: "0; curl=/x", expected: "curl=/x"},
		{header: "0; my_url=/x", expected: "my_url=/x"},
		{header: "5; noturl=/fake and url=/real", expected: "noturl=/fake and url=/real"},
		// the time needs a separator, whitespace or the end after it
		{header: "0/x", expected: ""},
		{header: "0url=/x", expected: ""},
		{header: "0; /x", expected: "/x"},
		{header: "0 /x", expected: "/x"},
		{header: "0,/x", expected: "/x"},
	}
	for _, tt := range tests {
		require.Equal(t, tt.expected, ParseRefreshTag(tt.header), "could not parse refresh header %q", tt.header)
	}
}

func TestParseRefreshTagNonASCII(t *testing.T) {
	// U+023A is 2 bytes and lowercases to a 3-byte rune
	for _, header := range []string{"0; \u023aurl", "0; curl \u023a url", "\u023aurl=/x"} {
		require.NotPanics(t, func() { ParseRefreshTag(header) }, "header %q", header)
	}
	require.Equal(t, "\u023aurl=/x", ParseRefreshTag("0; \u023aurl=/x"))
	require.Equal(t, "/x", ParseRefreshTag("0; \u0055RL=/x"))
}

func TestExtractParentPaths(t *testing.T) {
	urls := ExtractParentPaths("https://example.com/test/path/to/file.html")
	require.ElementsMatch(t, []string{"https://example.com/test/path/to", "https://example.com/test/path", "https://example.com/test"}, urls, "could not extract correct parent paths")
}

func TestExtractParentPathsKeepsEscapedSegments(t *testing.T) {
	cases := map[string][]string{
		// an encoded slash, question mark or hash belongs to its segment
		"https://example.com/a%2Fb/c/d":  {"https://example.com/a%2Fb/c", "https://example.com/a%2Fb"},
		"https://example.com/a%3Fb/c/d":  {"https://example.com/a%3Fb/c", "https://example.com/a%3Fb"},
		"https://example.com/a%23b/c/d":  {"https://example.com/a%23b/c", "https://example.com/a%23b"},
		"https://example.com/my%20dir/f": {"https://example.com/my%20dir"},
		"https://example.com/50%25/x/y":  {"https://example.com/50%25/x", "https://example.com/50%25"},
	}
	for in, want := range cases {
		require.Equal(t, want, ExtractParentPaths(in), in)
	}
}

func TestExtractParentPathsNormalizesSegments(t *testing.T) {
	cases := map[string][]string{
		"https://example.com//x//y":            {"https://example.com/x"},
		"https://example.com/a/./b/../c/d":     {"https://example.com/a/c", "https://example.com/a"},
		"https://example.com/a//b/./c/../d":    {"https://example.com/a/b", "https://example.com/a"},
		"https://example.com/../../a/b":        {"https://example.com/a"},
		"https://example.com:8443/x/y/z?q=1#f": {"https://example.com:8443/x/y", "https://example.com:8443/x"},
	}
	for in, want := range cases {
		require.Equal(t, want, ExtractParentPaths(in), in)
	}
}

func TestExtractParentPathsNeedsSchemeAndHost(t *testing.T) {
	for _, in := range []string{"//example.com/a/b", "/a/b/c", "example.com/a/b/c", "https://example.com", "https://example.com/", "https://example.com/a"} {
		require.Empty(t, ExtractParentPaths(in), in)
	}
}
