package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractRelativeEndpointsTemplateLiterals(t *testing.T) {
	tests := []struct {
		name string
		data string
		want []string
	}{
		{"backtick path", "fetch(`/api/users/list`)", []string{"/api/users/list"}},
		{"backtick absolute url", "const u = `https://example.com/v1/data`", []string{"https://example.com/v1/data"}},
		{"backtick file", "import(`./chunk-abc.js`)", []string{"./chunk-abc.js"}},
		{"backtick query stops at the closing backtick", "get(`/api/items?id=1&sort=asc`, opts)", []string{"/api/items?id=1&sort=asc"}},
		{"quotes still work", `fetch("/api/users/list")`, []string{"/api/users/list"}},
		{"dollar sign in a quoted query", `get("/api/items?price=$")`, []string{"/api/items?price=$"}},

		// an interpolation as the last path segment keeps the directory
		{"trailing path interpolation", "get(`/api/users/${id}`)", []string{"/api/users/"}},
		{"trailing path interpolation with a query", "get(`/api/users/${id}?full=1`)", []string{"/api/users/"}},

		// in the query the static part up to the value is kept
		{"query interpolation", "get(`/api/data?x=1&y=${v}`)", []string{"/api/data?x=1&y="}},
		{"query interpolation with a following parameter", "get(`https://example.com/api/data?id=${id}&k=2`)", []string{"https://example.com/api/data?id="}},
		{"query interpolated as a whole", "get(`/api/data?x=1&${rest}`)", []string{"/api/data?x=1&"}},
		{"query interpolation not at a value boundary", "get(`/api/data?x=1&y=a${v}`)", nil},

		// an interpolation in the middle of a path has no static endpoint
		{"path interpolation in the middle", "get(`/api/${v}/posts`)", nil},
		{"path interpolation in the middle of a longer path", "get(`/api/${v}/posts/list`)", nil},
		{"several path interpolations", "get(`/api/${a}/${b}/details`)", nil},
		{"interpolation inside a path segment", "get(`/api/user${id}/profile`)", nil},
		{"interpolation at the start", "get(`${base}/api/data`)", nil},

		// an expression can hold braces, quotes and template literals
		{"nested template in the expression", "get(`/api/data?x=${a ? `/p/q/r` : '/s/t/u'}`)", []string{"/api/data?x="}},
		{"object literal in the expression", "get(`/api/data?x=${JSON.stringify({a:1})}&y=2`)", []string{"/api/data?x="}},

		// outside backticks "${" is literal text, not an interpolation
		{"single quotes", "get('/api/${v}/data')", nil},
		{"double quotes", `get("/api/${v}/data")`, nil},
		{"single quoted query", "get('/api/data?y=${v}')", nil},
		{"literal in quotes next to a real endpoint", "a('/x/${y}'); b('/api/real/path')", []string{"/api/real/path"}},

		// a stray backtick is not a template literal
		{"unclosed backtick", "var s = `unterminated; fetch('/api/users/list')", []string{"/api/users/list"}},
		{"escaped interpolation is literal text", "get(`/api/users/\\${id}/list`)", nil},

		// template openers only count in code, and expressions are scanned
		{"backticks in comments do not pair", "/* ` */\nfetch('/api/users/list');\nconst s = '${id}';\n/* ` */", []string{"/api/users/list"}},
		{"backtick in a quoted string", "a(\"`\"); fetch('/api/users/list'); b('${id}'); c(\"`\")", []string{"/api/users/list"}},
		{"endpoint inside an expression", "fetch(`/api/users/${await fetch('/api/auth/token')}/posts`)", []string{"/api/auth/token"}},
		{"comment with a quote in an expression", "get(`/api/data?x=${id /* ' */}`)", []string{"/api/data?x="}},
		{"line comment after a colon", "a = b ? c:// `\nfetch('/api/users/list');\nconst s = '${id}';\n// `", []string{"/api/users/list"}},
		{"url scheme slashes are not a comment", "load(`/api/a/${x}`); u = https://example.com/api/b ; get(`/api/data?x=${id}`)", []string{"/api/a/", "https://example.com/api/b", "/api/data?x="}},
		{"escaped CRLF continuation in an expression string", "get(`/api/users/${\"foo\\\r\n}bar\"}`)", []string{"/api/users/"}},
		{"escaped LF continuation in an expression string", "get(`/api/users/${\"foo\\\n}bar\"}`)", []string{"/api/users/"}},
		{"plain code in an expression is not an endpoint", "get(`/api/data?x=${config.json}`)", []string{"/api/data?x="}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, nilIfEmpty(ExtractRelativeEndpoints(tc.data)))
		})
	}
}

func nilIfEmpty(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	return values
}
