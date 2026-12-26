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

// a Location the page spells its own way is still the request the client
// follows, so the parsed request for it must not be queued as a second one
func TestSplitFollowedRedirectMatchesACanonicalTarget(t *testing.T) {
	base, err := url.Parse("https://example.com/a")
	require.NoError(t, err)
	resp := &http.Response{
		Header:  http.Header{"Location": []string{"https://EXAMPLE.COM:443/b"}},
		Request: &http.Request{URL: base},
	}
	location := &navigation.Request{URL: "https://example.com/b", Attribute: "location"}

	kept, target, key := splitFollowedRedirect([]*navigation.Request{location}, resp, nil)

	require.Empty(t, kept)
	require.Equal(t, location, target)
	// the key is the canonical URL the client asks for, which is the one
	// reportFollowedRedirects looks up
	require.Equal(t, "https://example.com/b", key)
}
