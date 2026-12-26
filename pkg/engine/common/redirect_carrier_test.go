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

	kept, target, key := splitFollowedRedirect([]*navigation.Request{carrier, location}, resp, nil, nil)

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

	kept, target, key := splitFollowedRedirect([]*navigation.Request{location}, resp, nil, nil)

	require.Empty(t, kept)
	require.Equal(t, location, target)
	require.Equal(t, "https://xn--fsqu00a.xn--fiqs8s/next", key)
}

// a hop is checked as its Location names it and then in the form the client
// requests, so a rule written in either form holds for it
func TestSplitFollowedRedirectChecksBothSpellingsOfAHost(t *testing.T) {
	base, err := url.Parse("https://example.com/a")
	require.NoError(t, err)
	resp := &http.Response{
		Header:  http.Header{"Location": []string{"https://例子.中国/next"}},
		Request: &http.Request{URL: base},
	}
	location := &navigation.Request{URL: "https://xn--fsqu00a.xn--fiqs8s/next", Attribute: "location"}

	// an exclusion written in the host's own script
	unicodeOnly := func(u *url.URL) bool { return u.Host != "例子.中国" }
	kept, target, _ := splitFollowedRedirect([]*navigation.Request{location}, resp, nil, unicodeOnly)
	require.Equal(t, []*navigation.Request{location}, kept)
	require.Nil(t, target, "an excluded destination is not a followed target")

	// a scope rule written for the ASCII form
	asciiOnly := func(u *url.URL) bool { return u.Host == "xn--fsqu00a.xn--fiqs8s" }
	kept, target, _ = splitFollowedRedirect([]*navigation.Request{location}, resp, asciiOnly, nil)
	require.Empty(t, kept)
	require.Equal(t, location, target)
}
