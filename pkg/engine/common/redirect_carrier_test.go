package common

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/stretchr/testify/require"
)

// a GET carrier found in the redirect body carries a configured custom field
// that the Location request does not, so it has to survive the split
func TestSplitFollowedRedirectKeepsACarrierWithCustomFields(t *testing.T) {
	base, err := url.Parse("https://example.com/a")
	require.NoError(t, err)
	resp := &http.Response{
		Header:  http.Header{"Location": []string{"/a"}},
		Request: &http.Request{URL: base},
	}
	carrier := &navigation.Request{
		URL:          "https://example.com/a",
		Method:       http.MethodGet,
		CustomFields: map[string][]string{"csrf": {"token"}},
	}
	location := &navigation.Request{URL: "https://example.com/a", Attribute: "location"}

	kept, target, key := splitFollowedRedirect([]*navigation.Request{carrier, location}, resp, nil)

	require.Equal(t, "https://example.com/a", key)
	require.Equal(t, location, target)
	require.Equal(t, []*navigation.Request{carrier}, kept)
}

// a Location naming an internationalized host is the request the client
// follows, even though the parsed request for it carries the ASCII form
func TestSplitFollowedRedirectMatchesAnInternationalizedTarget(t *testing.T) {
	base, err := url.Parse("https://example.com/a")
	require.NoError(t, err)
	resp := &http.Response{
		Header:  http.Header{"Location": []string{"https://例子.中国/next"}},
		Request: &http.Request{URL: base},
	}
	location := &navigation.Request{URL: "https://xn--fsqu00a.xn--fiqs8s/next", Attribute: "location"}

	kept, target, key := splitFollowedRedirect([]*navigation.Request{location}, resp, nil)

	require.Empty(t, kept)
	require.Equal(t, location, target)
	require.Equal(t, "https://xn--fsqu00a.xn--fiqs8s/next", key)
}
