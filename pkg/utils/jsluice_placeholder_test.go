//go:build !(386 || windows)

package utils

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/jsluice"
	"github.com/stretchr/testify/require"
)

// TestJsluicePlaceholderIsNotFetched covers the marker jsluice leaves where a
// JavaScript expression it cannot resolve stood in a URL. A crawl that queued
// the marker asked the target for a path no page ever names, so the marker is
// trimmed away and what is left is the part of the URL the page does name.
func TestJsluicePlaceholderIsNotFetched(t *testing.T) {
	t.Run("a concatenated path keeps its prefix", func(t *testing.T) {
		endpoints := ExtractJsluiceEndpoints(`fetch("/api/items/" + id);`)
		require.Contains(t, endpointsOnly(endpoints), "/api/items/")
		require.NotContains(t, strings.Join(endpointsOnly(endpoints), " "), jsluice.ExpressionPlaceholder)
	})

	t.Run("a query value keeps the rest of the query", func(t *testing.T) {
		endpoints := ExtractJsluiceEndpoints(`fetch("/login?redirect=" + url + "&method=oauth");`)
		got := endpointsOnly(endpoints)
		require.Contains(t, got, "/login?method=oauth")
		require.NotContains(t, strings.Join(got, " "), jsluice.ExpressionPlaceholder)
	})

	t.Run("a bare expression is dropped", func(t *testing.T) {
		endpoints := ExtractJsluiceEndpoints(`fetch(someVariable);`)
		for _, endpoint := range endpointsOnly(endpoints) {
			require.NotEqual(t, jsluice.ExpressionPlaceholder, strings.Trim(endpoint, "/"), "a bare placeholder is not a URL")
		}
	})

	t.Run("an endpoint without the marker is untouched", func(t *testing.T) {
		endpoints := ExtractJsluiceEndpoints(`fetch("/api/plain/list.json");`)
		require.Contains(t, endpointsOnly(endpoints), "/api/plain/list.json")
	})
}

// TestResolvableJsluiceEndpoint covers the trimming rule on its own, including
// the shapes a crawl meets in minified code.
func TestResolvableJsluiceEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		want     string
		wantOK   bool
	}{
		{name: "no marker", endpoint: "/api/list", want: "/api/list", wantOK: true},
		{name: "a name that begins with the marker", endpoint: "/api/EXPRESS/rates", want: "/api/EXPRESS/rates", wantOK: true},
		{name: "a name that ends with the marker", endpoint: "/api/myEXPR", want: "/api/myEXPR", wantOK: true},
		{name: "marker as a path segment", endpoint: "/api/items/EXPR", want: "/api/items/", wantOK: true},
		{name: "marker inside a path segment", endpoint: "/api/items/EXPR.json", want: "/api/items/", wantOK: true},
		{name: "absolute url with a marker segment", endpoint: "https://example.com/api/EXPR/x", want: "https://example.com/api/", wantOK: true},
		{name: "marker at the root of the path", endpoint: "/EXPR", want: "", wantOK: false},
		{name: "bare marker", endpoint: "EXPR", want: "", wantOK: false},
		{name: "marker in the host", endpoint: "https://EXPR.example.com/api/x", want: "", wantOK: false},
		{name: "marker in the userinfo", endpoint: "https://EXPR:pw@example.com/api/x", want: "", wantOK: false},
		{name: "marker in the query only", endpoint: "/search?id=EXPR&page=2", want: "/search?page=2", wantOK: true},
		{name: "marker as a query name", endpoint: "/search?EXPR=1&page=2", want: "/search?page=2", wantOK: true},
		{name: "every query parameter carries the marker", endpoint: "/search?a=EXPR&b=EXPR", want: "/search", wantOK: true},
		{name: "marker in the fragment", endpoint: "/page#EXPR", want: "/page", wantOK: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, ok := resolvableJsluiceEndpoint(test.endpoint)
			require.Equal(t, test.wantOK, ok)
			require.Equal(t, test.want, got)
		})
	}
}

func endpointsOnly(endpoints []JSLuiceEndpoint) []string {
	urls := make([]string, 0, len(endpoints))
	for _, endpoint := range endpoints {
		urls = append(urls, endpoint.Endpoint)
	}
	return urls
}

// TestJsluiceEndpointsAreNotRepeated covers the same URL reported by more than
// one matcher for a single call, which the crawl used to queue twice.
func TestJsluiceEndpointsAreNotRepeated(t *testing.T) {
	endpoints := ExtractJsluiceEndpoints(`fetch("/api/items/" + id);`)
	seen := make(map[string]int, len(endpoints))
	for _, endpoint := range endpoints {
		seen[endpoint.Type+" "+endpoint.Endpoint]++
	}
	for key, count := range seen {
		require.Equal(t, 1, count, "%s was reported %d times", key, count)
	}
	require.NotEmpty(t, endpoints)
}

// TestJsluicePlaceholderKeepsWhatItDidNotTrim covers the endpoints where only
// the query or the fragment carries the placeholder: the path is the page's
// own and stays exactly as written, escaped separators included.
func TestJsluicePlaceholderKeepsWhatItDidNotTrim(t *testing.T) {
	tests := []struct {
		endpoint string
		want     string
	}{
		{endpoint: "/?a=EXPR&b=1", want: "/?b=1"},
		{endpoint: "https://example.com/?a=EXPR", want: "https://example.com/"},
		{endpoint: "/api/a%2Fb?q=EXPR", want: "/api/a%2Fb"},
		{endpoint: "/page?x=1#EXPR", want: "/page?x=1"},
	}
	for _, test := range tests {
		t.Run(test.endpoint, func(t *testing.T) {
			got, ok := resolvableJsluiceEndpoint(test.endpoint)
			require.True(t, ok)
			require.Equal(t, test.want, got)
		})
	}
}
