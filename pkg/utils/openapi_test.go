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

	t.Run("yaml values keep their text", func(t *testing.T) {
		spec := `openapi: 3.0.3
paths:
  /reports/{day}:
    get:
      parameters:
        - {name: day, in: path, schema: {type: string, format: date, example: 2024-01-31}}
  /releases/{version}:
    get:
      parameters:
        - {name: version, in: path, example: 1.0}
  /stores/{code}:
    get:
      parameters:
        - {name: code, in: path, schema: {default: 0123}}
  /tags/{tag}:
    get:
      parameters:
        - {name: tag, in: path, example: null, schema: {example: {a: b}, enum: [2.10, 2.9]}}
  /empty/{id}:
    get:
      parameters:
        - {name: id, in: path, example: null}
`
		endpoints, ok := OpenAPIEndpoints([]byte(spec))
		require.True(t, ok)
		require.Equal(t, []string{"/releases/1.0", "/reports/2024-01-31", "/stores/0123", "/tags/2.10"}, endpoints)
	})

	t.Run("json string escapes", func(t *testing.T) {
		for name, spec := range map[string]string{
			"escaped slash":  `{"openapi":"3.0.0","servers":[{"url":"\/api"}],"paths":{"\/users":{"get":{}},"\/v\/{version}":{"get":{"parameters":[{"name":"version","in":"path","example":1.0}]}}}}`,
			"surrogate pair": `{"openapi":"3.0.0","info":{"description":"\ud83d\ude80"},"servers":[{"url":"/api"}],"paths":{"/users":{"get":{}},"/v/{version}":{"get":{"parameters":[{"name":"version","in":"path","example":1.0}]}}}}`,
		} {
			t.Run(name, func(t *testing.T) {
				endpoints, ok := OpenAPIEndpoints([]byte(spec))
				require.True(t, ok)
				require.Equal(t, []string{"/api/users", "/api/v/1.0"}, endpoints)
			})
		}
	})

	t.Run("other json escapes are kept", func(t *testing.T) {
		spec := `{"openapi":"3.0.0","info":{"description":"\u007f \u0000 \ud83d \\/"},"paths":{"\/v\/{id}":{"get":{"parameters":[{"name":"id","in":"path","example":"\u0085"}]}}}}`
		endpoints, ok := OpenAPIEndpoints([]byte(spec))
		require.True(t, ok)
		require.Equal(t, []string{"/v/%C2%85"}, endpoints)
	})

	t.Run("absolute and templated servers", func(t *testing.T) {
		endpoints, ok := OpenAPIEndpoints([]byte(`{"openapi":"3.1.0","servers":[{"url":"https://api.example.com/v2/"}],"paths":{"/ping":{"get":{}}}}`))
		require.True(t, ok)
		require.Equal(t, []string{"https://api.example.com/v2/ping"}, endpoints)

		endpoints, ok = OpenAPIEndpoints([]byte(`{"openapi":"3.1.0","servers":[{"url":"{scheme}://{host}:{port}/{basePath}","variables":{"scheme":{"default":"https"},"host":{"default":"api.example.com"},"port":{"default":"8443"},"basePath":{"default":"v2/"}}}],"paths":{"/ping":{"get":{}}}}`))
		require.True(t, ok)
		require.Equal(t, []string{"https://api.example.com:8443/v2/ping"}, endpoints)

		endpoints, ok = OpenAPIEndpoints([]byte(`{"openapi":"3.1.0","servers":[{"url":"{scheme}://api.example.com"}],"paths":{"/ping":{"get":{}}}}`))
		require.True(t, ok)
		require.Empty(t, endpoints)

		endpoints, ok = OpenAPIEndpoints([]byte(`{"openapi":"3.1.0","servers":[{"url":"{scheme}://{host}/api","variables":{"scheme":{"default":"https"}}}],"paths":{"/ping":{"get":{}}}}`))
		require.True(t, ok)
		require.Empty(t, endpoints)
	})

	t.Run("parameter refs", func(t *testing.T) {
		spec3 := `{
			"openapi": "3.0.3",
			"components": {
				"parameters": {
					"UserId": {"name": "id", "in": "path", "schema": {"example": 7}},
					"Cyclic": {"$ref": "#/components/parameters/Cyclic"}
				}
			},
			"paths": {
				"/users/{id}": {
					"parameters": [{"$ref": "#/components/parameters/UserId"}],
					"get": {}
				},
				"/broken/{id}": {
					"get": {"parameters": [{"$ref": "#/components/parameters/Cyclic"}]}
				},
				"/missing/{id}": {
					"get": {"parameters": [{"$ref": "#/components/parameters/DoesNotExist"}]}
				}
			}
		}`
		endpoints, ok := OpenAPIEndpoints([]byte(spec3))
		require.True(t, ok)
		require.Equal(t, []string{"/users/7"}, endpoints)

		spec2 := `swagger: "2.0"
basePath: /v1
parameters:
  OrderId:
    name: orderId
    in: path
    type: string
    default: ord-9
paths:
  /orders/{orderId}:
    get:
      parameters:
        - $ref: "#/parameters/OrderId"
`
		endpoints, ok = OpenAPIEndpoints([]byte(spec2))
		require.True(t, ok)
		require.Equal(t, []string{"/v1/orders/ord-9"}, endpoints)
	})

	t.Run("operation parameter overrides path parameter", func(t *testing.T) {
		spec := `{
			"openapi": "3.0.3",
			"paths": {
				"/override-value/{id}": {
					"parameters": [{"name": "id", "in": "path", "schema": {"example": 1}}],
					"get": {"parameters": [{"name": "id", "in": "path", "schema": {"example": 2}}]}
				},
				"/override-clears-value/{id}": {
					"parameters": [{"name": "id", "in": "path", "schema": {"example": 1}}],
					"get": {"parameters": [{"name": "id", "in": "path", "schema": {"type": "string"}}]}
				},
				"/different-in-preserved/{id}": {
					"parameters": [{"name": "id", "in": "path", "schema": {"example": 5}}],
					"get": {"parameters": [{"name": "id", "in": "query", "schema": {"type": "string"}}]}
				}
			}
		}`
		endpoints, ok := OpenAPIEndpoints([]byte(spec))
		require.True(t, ok)
		require.Equal(t, []string{"/different-in-preserved/5", "/override-value/2"}, endpoints)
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
