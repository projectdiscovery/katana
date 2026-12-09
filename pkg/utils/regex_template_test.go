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

		// a dot relative prefix is a path from the document, not a word
		{"dot relative prefix with an interpolation", "get(`./api/users/${id}`)", []string{"./api/users/"}},
		{"parent relative prefix with an interpolation", "get(`../api/users/${id}`)", []string{"../api/users/"}},
		{"bare word prefix is not a request", "get(`app/${id}`)", nil},

		// an absolute url after an interpolation keeps the static part of its
		// path when a second interpolation follows it
		{"url after an interpolation with another interpolation", "const u = `${base} https://api.example.com/v1/items/${id}`", []string{"https://api.example.com/v1/items/"}},
		{"url before another interpolation on the same line", "const u = `${a} https://api.example.com/v1/${b} and https://example.com/docs/${c}`", []string{"https://api.example.com/v1/", "https://example.com/docs/"}},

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
		{"label named like a scheme before a comment", "https:// `\nfetch('/api/users/list');\nconst s = '${id}';\n/* ` */", []string{"/api/users/list"}},
		{"wss label before a comment", "wss:// `\nfetch('/api/users/list');\nconst s = '${id}';\n// `", []string{"/api/users/list"}},
		{"plain code in an expression is not an endpoint", "get(`/api/data?x=${config.json}`)", []string{"/api/data?x="}},

		// the static text after an interpolation still holds its full URLs
		{"static text after an interpolation keeps a full url", "warn(`${n} requests are queued.\nSee https://docs.aws.amazon.com/sdk/node-configuring-maxsockets.html`)", []string{"https://docs.aws.amazon.com/sdk/node-configuring-maxsockets.html"}},
		{"static text after a second interpolation keeps its url", "log(`${a}/${b} failed, see https://example.com/help/queue`)", []string{"https://example.com/help/queue"}},

		// the static text before an interpolation still holds its full URLs
		{"static text before an interpolation keeps a full url", "warn(`See https://example.com/docs for more ${n}`)", []string{"https://example.com/docs"}},
		{"url with a query before an interpolation", "const u = `https://example.com/a/b?id=1 ${x}`", []string{"https://example.com/a/b?id=1"}},
		{"absolute url prefix with a middle interpolation", "get(`https://example.com/v1/${path}/end`)", []string{"https://example.com/v1/"}},

		// two urls in one message stay two endpoints, also when the first has a query
		{"two urls on one line, the first with a query", "log(`${n} see https://example.com/api/data?id=1 https://example.net/help/queue`)", []string{"https://example.com/api/data?id=1", "https://example.net/help/queue"}},
		{"two urls on two lines, the first with a query", "log(`${n} see https://example.com/api/data?id=1\nhttps://example.net/help/queue`)", []string{"https://example.com/api/data?id=1", "https://example.net/help/queue"}},

		// a prefix with no leading slash and no scheme is a word, not a request
		{"bare prefix", "[`app/${appId}`]", nil},
		{"bare api prefix", "[`api/${serviceId}`]", nil},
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

func TestExtractRelativeEndpointsRegexLiterals(t *testing.T) {
	tests := []struct {
		name string
		data string
		want []string
	}{
		// a quote inside a regex literal is not a string opener
		{"quote in a regex after =", "const r = /\"/; fetch(`/api/users/${id}`); const q = \"/other/path\";", []string{"/api/users/", "/other/path"}},
		{"quote in a regex after (", "if (/'/.test(s)) get(`/api/users/${id}`); a('/other/path')", []string{"/api/users/", "/other/path"}},
		{"quote in a regex after return", "function f(s){ return /\"/.test(s) }\nget(`/api/users/${id}`); a(\"/other/path\")", []string{"/api/users/", "/other/path"}},
		{"backtick in a regex", "const r = /`/g; get(`/api/users/${id}`); a('/other/path')", []string{"/api/users/", "/other/path"}},
		{"slash in a character class", "const r = /[/\"]/; get(`/api/users/${id}`); a('/other/path')", []string{"/api/users/", "/other/path"}},
		{"escaped slash in a regex", "const r = /a\\/\"b/; get(`/api/users/${id}`); a('/other/path')", []string{"/api/users/", "/other/path"}},
		{"regex inside an interpolation", "get(`/api/users/${/\"/.test(x) ? 'a' : 'b'}`); a('/other/path')", []string{"/api/users/", "/other/path"}},
		{"brace in a regex inside an interpolation", "get(`/api/data?x=${/}/.test(s)}&y=1`); a('/other/path')", []string{"/api/data?x=", "/other/path"}},

		// a slash that divides is not a regex
		{"division after an identifier", "const h = total / 2; get(`/api/users/${id}`); a(\"/other/path\"); const k = n / 3", []string{"/api/users/", "/other/path"}},
		{"division after a closing parenthesis", "const h = (a + b) / 2 + \"'\"; get(`/api/users/${id}`); a('/other/path')", []string{"/api/users/", "/other/path"}},
		{"division after a closing bracket", "const h = x[1] / 2 / 3; get(`/api/users/${id}`); a('/other/path')", []string{"/api/users/", "/other/path"}},
		{"division after a number", "const h = 10 / 2; const s = \"'\"; get(`/api/users/${id}`); a('/other/path')", []string{"/api/users/", "/other/path"}},
		{"division after a string", "const h = \"6\" / 2; get(`/api/users/${id}`); a('/other/path')", []string{"/api/users/", "/other/path"}},
		{"division inside an interpolation", "get(`/api/users/${a / 2 + '/x/y'}`); b('/other/path')", []string{"/api/users/", "/other/path"}},

		// a slash with no closing slash on its line is not a regex
		{"unclosed slash after =", "x = /\nget(`/api/users/${id}`); a('/other/path')", []string{"/api/users/", "/other/path"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.ElementsMatch(t, tc.want, ExtractRelativeEndpoints(tc.data))
		})
	}
}
