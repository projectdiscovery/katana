package navigation

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAbsoluteURLStripsWhitespaceLikeABrowser(t *testing.T) {
	base, err := url.Parse("https://example.com/dir/page.html")
	require.NoError(t, err)
	resp := Response{Resp: &http.Response{Request: &http.Request{URL: base}}}

	tests := map[string]string{
		"  /spaced.html  ":         "https://example.com/spaced.html",
		"\n\t/templated.html\n":    "https://example.com/templated.html",
		"rel.html ":                "https://example.com/dir/rel.html",
		"/a\n/b.html":              "https://example.com/a/b.html",
		"  #frag":                  "",
		"  https://other.test/x  ": "https://other.test/x",
		"/keep%20inner space.html": "https://example.com/keep%20inner%20space.html",
	}
	for in, want := range tests {
		require.Equal(t, want, resp.AbsoluteURL(in), "input %q", in)
	}
}
