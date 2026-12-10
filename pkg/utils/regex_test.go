package utils

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPageBodyRegex(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected []string
	}{
		{
			name:  "Mix of patterns",
			input: `Some text <a href="./rel/file.txt">link1</a> and <img src="../rel2/file.php"/> also http://a.com/b.html and https://c.com/d.aspx?p=1 finally /abs/path.js and rel/path/script.py end`,
			expected: []string{
				"./rel/file.txt",           // BodyC0
				"../rel2/file.php",         // BodyC0
				"http://a.com/b.html",      // BodyC1
				"https://c.com/d.aspx?p=1", // BodyC1
				"/abs/path.js",             // BodyC2
				"rel/path/script.py",       // BodyC3
			},
		},
		{
			name:     "No matches",
			input:    "Just some plain text without any URLs or paths.",
			expected: []string{},
		},
		{
			name:     "Only BodyC0",
			input:    `"./path1" '../path2'`,
			expected: []string{"./path1", "../path2"},
		},
		{
			name:     "Only BodyC1",
			input:    `http://example.com/page1 https://secure.com/page2`,
			expected: []string{"http://example.com/page1", "https://secure.com/page2"},
		},
		{
			name:     "Only BodyC2",
			input:    `"/path/to/file.css" '/another/script.js'`,
			expected: []string{"/path/to/file.css", "/another/script.js"},
		},
		{
			name:     "Only BodyC3",
			input:    `"relative/path/file.php" 'another/relative/page.html'`,
			expected: []string{"relative/path/file.php", "another/relative/page.html"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			matches := pageBodyRegex.FindAllStringSubmatch(tc.input, -1)
			actual := []string{}
			for _, match := range matches {
				if len(match) > 1 {
					actual = append(actual, match[1]) // Extract the first capture group
				}
			}
			assert.ElementsMatch(t, tc.expected, actual, "Input: %s", tc.input)
		})
	}
}

func TestRelativeEndpointsRegex(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected []string
	}{
		{
			name:  "Mix of patterns in JS-like context",
			input: `var u1 = "https://d.com/e.php?q=1"; let u2 = './f/g.js'; const u3 = '../h/i.html'; func('/j/k/lll'); load('m/nnn/'); action("o/p.action");`,
			expected: []string{
				"https://d.com/e.php?q=1", // JsC0
				"./f/g.js",                // JsC1
				"../h/i.html",             // JsC1
				"/j/k/lll",                // JsC2
				"m/nnn/",                  // JsC3
				"o/p.action",              // JsC1
			},
		},
		{
			name:     "No matches",
			input:    "var x = 1; let y = 'hello'; const z = true;",
			expected: []string{},
		},
		{
			name:     "Only JsC0",
			input:    `"https://example.com/api/v1?key=123" 'http://localhost:8080/test#section'`,
			expected: []string{"https://example.com/api/v1?key=123", "http://localhost:8080/test#section"},
		},
		{
			name:     "Only JsC1",
			input:    `"./script.js" 'page.php?id=5'`,
			expected: []string{"./script.js", "page.php?id=5"},
		},
		{
			name:     "Only JsC2",
			input:    `"/api/v2/users" '/data/items/fetch'`,
			expected: []string{"/api/v2/users", "/data/items/fetch"},
		},
		{
			name:     "Only JsC3",
			input:    `"./images/" '../assets/' "static/"`,
			expected: []string{"./images/", "../assets/", "static/"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			matches := relativeEndpointsRegex.FindAllStringSubmatch(tc.input, -1)
			actual := []string{}
			for _, match := range matches {
				if len(match) > 1 {
					actual = append(actual, match[1]) // Extract the first capture group
				}
			}
			assert.ElementsMatch(t, tc.expected, actual, "Input: %s", tc.input)
		})
	}
}

func TestExtractBodyEndpointsKeepsPort(t *testing.T) {
	data := `<a href="http://example.com:8080/b/x.html">x</a> see https://example.com:8443/api/v1`

	assert.ElementsMatch(t, []string{"http://example.com:8080/b/x.html", "https://example.com:8443/api/v1"}, ExtractBodyEndpoints(data))
}

func TestExtractEndpointsUnescapesJSONSlashes(t *testing.T) {
	data := `{"abs":"http:\/\/example.com\/a\/x.html","rel":"\/a\/rel.html"}`

	assert.ElementsMatch(t, []string{"http://example.com/a/x.html", "/a/rel.html"}, ExtractBodyEndpoints(data))
	assert.ElementsMatch(t, []string{"http://example.com/a/x.html", "/a/rel.html"}, ExtractRelativeEndpoints(data))
}

func TestExtractEndpointsDecodesUnicodeEscapes(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected []string
	}{
		{"escaped slashes", `{link:"\u002Fapi\u002Fproducts\u002Fitem"}`, []string{"/api/products/item"}},
		{"lowercase hex", `{link:"\u002fapi\u002forders"}`, []string{"/api/orders"}},
		{"absolute url", `{api:"https:\u002F\u002Fexample.com\u002Fv1\u002Fusers"}`, []string{"https://example.com/v1/users"}},
		{"query characters", `{u:"\u002Fsearch.php\u003Fq=1\u0026page=2"}`, []string{"/search.php?q=1&page=2"}},
		{"double escaped inside a JS string", `JSON.parse('{"cart":"\\u002Fapi\\u002Fcart"}')`, []string{"/api/cart"}},
		{"double escaped inside a double-quoted JS string", `JSON.parse("{\"cart\":\"\\u002Fapi\\u002Fcart\"}")`, []string{"/api/cart"}},
		{"escaped dollar before brace does not become template syntax", "fetch(`/search.php?q=prefix\\u0024{token}&page=1`)", []string{"/search.php?q=prefix\\u0024{token}&page=1"}},
		{"escaped slash before genuine template interpolation", "fetch(`/api\\u002Fusers\\u002F${id}`)", []string{"/api/users/"}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			assert.ElementsMatch(t, tc.expected, ExtractRelativeEndpoints(tc.input))
		})
	}
}

func TestExtractBodyEndpointsDecodesUnicodeEscapes(t *testing.T) {
	data := `<script>window.__NUXT__={a:"\u002Fapi\u002Fitems.json",b:"http:\u002F\u002Fexample.com\u002Fx\u002Fy"}</script>`

	assert.ElementsMatch(t, []string{"/api/items.json", "http://example.com/x/y"}, ExtractBodyEndpoints(data))
}

func TestUnescapeURLCharsKeepsDelimiterEscapes(t *testing.T) {
	assert.Equal(t, `"/a\u0022/b\u0027\u005c\u003c\u0020"`, unescapeURLChars(`"\u002Fa\u0022\/b\u0027\u005c\u003c\u0020"`))
}
