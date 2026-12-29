package navigation

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// The htmx parser discovers hx-put and hx-patch endpoints, so a navigation
// request is not always a GET or a POST. RequestURL is the key the crawler
// dedupes and reports on, so an empty key for those methods makes every PUT
// and PATCH after the first look like a duplicate of it.
func TestRequestURLKeysEveryMethod(t *testing.T) {
	put := &Request{Method: http.MethodPut, URL: "https://example.com/a"}
	patch := &Request{Method: http.MethodPatch, URL: "https://example.com/b"}
	get := &Request{Method: http.MethodGet, URL: "https://example.com/a"}
	post := &Request{Method: http.MethodPost, URL: "https://example.com/a", Body: "b"}

	require.NotEmpty(t, put.RequestURL())
	require.NotEqual(t, put.RequestURL(), patch.RequestURL())
	require.NotEqual(t, put.RequestURL(), get.RequestURL())

	// the keys of the two methods that always worked keep their shape
	require.Equal(t, "https://example.com/a", get.RequestURL())
	require.Equal(t, "https://example.com/a:b", post.RequestURL())
}

// A POST, PUT, PATCH and DELETE to one url may carry the same body, or none at
// all, and are still four different requests. The dedupe key carries the method
// for the methods that share the post key shape, or the crawler discards three
// of them as duplicates of the first.
func TestRequestKeySeparatesMethodsWithTheSameBody(t *testing.T) {
	const url = "https://example.com/a"
	methods := []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete}
	seen := make(map[string]string, 2*len(methods))
	for _, method := range methods {
		for _, body := range []string{"", "b"} {
			key := (&Request{Method: method, URL: url, Body: body}).RequestKey()
			require.NotEmpty(t, key, method)
			if other, ok := seen[key]; ok {
				t.Fatalf("%s and %s share the key %q for body %q", other, method, key, body)
			}
			seen[key] = method
		}
	}

	// the url itself is unchanged for those methods, and the key the caller
	// normalized keeps its shape plus the method
	put := &Request{Method: http.MethodPut, URL: url, Body: "b"}
	require.Equal(t, url+":b", put.RequestURL())
	require.Equal(t, http.MethodPut+" "+url+":b", put.RequestKey())
	require.Equal(t, http.MethodPut+" "+url, put.RequestKeyFor(url))

	// a get keeps the bare url as its key, a post carries its method like
	// the other body-carrying methods do
	get := &Request{Method: http.MethodGet, URL: url}
	require.Equal(t, url, get.RequestURL())
	require.Equal(t, url, get.RequestKey())
	post := &Request{Method: http.MethodPost, URL: url, Body: "b"}
	require.Equal(t, url+":b", post.RequestURL())
	require.Equal(t, http.MethodPost+" "+url+":b", post.RequestKey())
	require.Equal(t, http.MethodPost+" "+url, post.RequestKeyFor(url))
}

// A colon is legal in a path segment, so the bare "url:body" shape a post
// used to key on is also a plain get url: a form posting q=katana to
// /search and a link to /search:q=katana are different requests, and the
// dedupe key must not treat the second one found as a duplicate.
func TestRequestKeySeparatesPostFromGetWithColonInPath(t *testing.T) {
	post := &Request{Method: http.MethodPost, URL: "https://example.com/search", Body: "q=katana"}
	get := &Request{Method: http.MethodGet, URL: "https://example.com/search:q=katana"}
	require.NotEqual(t, get.RequestKey(), post.RequestKey())

	// an empty body collides the same way with a url that ends in a colon
	emptyPost := &Request{Method: http.MethodPost, URL: "https://example.com/search"}
	colonGet := &Request{Method: http.MethodGet, URL: "https://example.com/search:"}
	require.NotEqual(t, colonGet.RequestKey(), emptyPost.RequestKey())
}

// The host is converted the way a browser converts it: a label an STD3 lookup
// refuses is still converted when the only complaint is its shape, since a
// browser sends those hosts and a resolver takes them.
func TestASCIIHostConvertsHostsAnSTD3LookupRefuses(t *testing.T) {
	cases := map[string]string{
		"https://例子.中国/x":          "https://xn--fsqu00a.xn--fiqs8s/x",
		"https://foo_bar.例子.中国/x":  "https://foo_bar.xn--fsqu00a.xn--fiqs8s/x",
		"https://-foo.例子.中国/x":     "https://-foo.xn--fsqu00a.xn--fiqs8s/x",
		"https://foo-.例子.中国/x":     "https://foo-.xn--fsqu00a.xn--fiqs8s/x",
		"https://例子。中国/x":          "https://xn--fsqu00a.xn--fiqs8s/x",
		"https://example.com/x":    "https://example.com/x",
		"https://例子.中国:8443/x?q=1": "https://xn--fsqu00a.xn--fiqs8s:8443/x?q=1",
		// a joiner is what makes a host read as one name and resolve as
		// another, so that label is left as the page wrote it
		"https://例\u200d子.中国/x": "https://例\u200d子.中国/x",
		"not a url":             "not a url",
		// a relaxed profile maps these onto URL delimiters, so a character
		// written inside the host would move the boundary of the authority
		"https://example.com：8443/x": "https://example.com：8443/x",
		"https://foo／bar.例子.中国/x":    "https://foo／bar.例子.中国/x",
	}
	for raw, want := range cases {
		require.Equal(t, want, ASCIIHost(raw), "host of %q", raw)
	}
}
