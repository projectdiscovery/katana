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

	// the two key shapes the crawler already relies on are unchanged
	get := &Request{Method: http.MethodGet, URL: url}
	require.Equal(t, url, get.RequestURL())
	require.Equal(t, url, get.RequestKey())
	post := &Request{Method: http.MethodPost, URL: url, Body: "b"}
	require.Equal(t, url+":b", post.RequestURL())
	require.Equal(t, url+":b", post.RequestKey())
}
