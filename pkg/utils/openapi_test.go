package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOpenAPIEndpoints(t *testing.T) {
	t.Run("openapi 3 json", func(t *testing.T) {
		spec := `{"openapi":"3.0.3","servers":[{"url":"/api/v1"}],"paths":{
			"/users":{"get":{},"post":{}},
			"/users/{id}":{"parameters":[{"name":"id","in":"path","schema":{"example":42}}],"get":{},"delete":{}},
			"/reports/{reportId}":{"get":{"parameters":[{"name":"reportId","in":"path","schema":{"type":"string"}}]}},
			"/files/{name}":{"get":{"parameters":[{"name":"name","in":"path","example":"a b"}]}},
			"/admin/purge":{"delete":{}}}}`
		endpoints, ok := OpenAPIEndpoints([]byte(spec))
		require.True(t, ok)
		require.Equal(t, []string{"/api/v1/files/a%20b", "/api/v1/users", "/api/v1/users/42"}, endpoints)
	})

	t.Run("swagger 2 yaml", func(t *testing.T) {
		spec := `swagger: "2.0"
basePath: /legacy/
paths:
  /orders:
    get: {}
  /orders/{orderId}:
    get:
      parameters:
        - {name: orderId, in: path, type: string, x-example: A-7}
  /status/{state}:
    get:
      parameters:
        - {name: state, in: path, type: string, enum: [open, closed]}
`
		endpoints, ok := OpenAPIEndpoints([]byte(spec))
		require.True(t, ok)
		require.Equal(t, []string{"/legacy/orders", "/legacy/orders/A-7", "/legacy/status/open"}, endpoints)
	})

	t.Run("absolute and templated servers", func(t *testing.T) {
		endpoints, ok := OpenAPIEndpoints([]byte(`{"openapi":"3.1.0","servers":[{"url":"https://api.example.com/v2/"}],"paths":{"/ping":{"get":{}}}}`))
		require.True(t, ok)
		require.Equal(t, []string{"https://api.example.com/v2/ping"}, endpoints)

		endpoints, ok = OpenAPIEndpoints([]byte(`{"openapi":"3.1.0","servers":[{"url":"{scheme}://api.example.com"}],"paths":{"/ping":{"get":{}}}}`))
		require.True(t, ok)
		require.Equal(t, []string{"/ping"}, endpoints)
	})

	t.Run("not a spec", func(t *testing.T) {
		for _, body := range []string{
			`{"paths":{"/a":{"get":{}}}}`,
			`{"openapi":"3.0.0","paths":{}}`,
			`{"items":[1,2,3]}`,
			`<html><body>swagger paths</body></html>`,
			`{"openapi":"3.0.0","paths":{"/a":`,
		} {
			_, ok := OpenAPIEndpoints([]byte(body))
			require.False(t, ok, body)
		}
	})
}
