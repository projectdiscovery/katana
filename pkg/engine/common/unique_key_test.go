package common

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/stretchr/testify/require"
)

func TestUniqueKeyNormalizesURLWithoutBody(t *testing.T) {
	t.Run("ignore query params preserves distinct request bodies", func(t *testing.T) {
		shared, _ := newTestShared(2, func(o *types.Options) {
			o.IgnoreQueryParams = true
		})

		postA := &navigation.Request{Method: http.MethodPost, URL: "http://127.0.0.1/submit?a=1", Body: "x=1&y=2"}
		postB := &navigation.Request{Method: http.MethodPost, URL: "http://127.0.0.1/submit?a=1", Body: "x=9&y=9"}
		postC := &navigation.Request{Method: http.MethodPost, URL: "http://127.0.0.1/submit?a=2", Body: "x=1&y=2"}

		require.Equal(t, "POST http://127.0.0.1/submit?a:x=1&y=2", shared.uniqueKey(postA))
		require.Equal(t, "POST http://127.0.0.1/submit?a:x=9&y=9", shared.uniqueKey(postB))
		require.NotEqual(t, shared.uniqueKey(postA), shared.uniqueKey(postB))
		require.Equal(t, shared.uniqueKey(postA), shared.uniqueKey(postC))
	})

	t.Run("filter similar normalizes URL path segments with body", func(t *testing.T) {
		shared, _ := newTestShared(2, func(o *types.Options) {
			o.FilterSimilar = true
		})
		shared.PathTrie = utils.NewPathTrie(10)

		post123 := &navigation.Request{Method: http.MethodPost, URL: "http://127.0.0.1/users/123", Body: "k=v"}
		post456 := &navigation.Request{Method: http.MethodPost, URL: "http://127.0.0.1/users/456", Body: "k=v"}
		postOtherBody := &navigation.Request{Method: http.MethodPost, URL: "http://127.0.0.1/users/123", Body: "k=other"}

		require.Equal(t, "POST http://127.0.0.1/users/{num}:k=v", shared.uniqueKey(post123))
		require.Equal(t, shared.uniqueKey(post123), shared.uniqueKey(post456))
		require.NotEqual(t, shared.uniqueKey(post123), shared.uniqueKey(postOtherBody))
	})

	t.Run("filter similar does not parse body as URL path or fragment", func(t *testing.T) {
		shared, _ := newTestShared(2, func(o *types.Options) {
			o.FilterSimilar = true
		})
		shared.PathTrie = utils.NewPathTrie(10)

		postPathA := &navigation.Request{Method: http.MethodPost, URL: "http://127.0.0.1/submit", Body: "next=/orders/1"}
		postPathB := &navigation.Request{Method: http.MethodPost, URL: "http://127.0.0.1/submit", Body: "next=/orders/2"}
		postFragA := &navigation.Request{Method: http.MethodPost, URL: "http://127.0.0.1/submit", Body: "a=1#one"}
		postFragB := &navigation.Request{Method: http.MethodPost, URL: "http://127.0.0.1/submit", Body: "a=1#two"}

		require.NotEqual(t, shared.uniqueKey(postPathA), shared.uniqueKey(postPathB))
		require.NotEqual(t, shared.uniqueKey(postFragA), shared.uniqueKey(postFragB))
	})

	t.Run("method prefix and empty key remain unchanged", func(t *testing.T) {
		shared, _ := newTestShared(2, func(o *types.Options) {
			o.IgnoreQueryParams = true
			o.FilterSimilar = true
		})
		shared.PathTrie = utils.NewPathTrie(10)

		putReq := &navigation.Request{Method: http.MethodPut, URL: "http://127.0.0.1/items/7?q=1", Body: "a=1&b=2"}
		getReq := &navigation.Request{Method: http.MethodGet, URL: "http://127.0.0.1/items/7?q=1"}
		headReq := &navigation.Request{Method: http.MethodHead, URL: "http://127.0.0.1/items/7"}

		require.Equal(t, "PUT http://127.0.0.1/items/{num}?q:a=1&b=2", shared.uniqueKey(putReq))
		require.Equal(t, "http://127.0.0.1/items/{num}?q", shared.uniqueKey(getReq))
		require.Equal(t, "", shared.uniqueKey(headReq))
	})
}
