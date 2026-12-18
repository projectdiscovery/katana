package parser

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHTMLInlineReferenceParsers(t *testing.T) {
	const base = "https://example.com"
	tests := []struct {
		name string
		html string
		want []string
	}{
		{"style element url and import", `<style>.a{background:url(/img/bg.png)} @import "/css/theme.css"; @import url('/css/more.css');</style>`,
			[]string{base + "/css/more.css", base + "/css/theme.css", base + "/img/bg.png"}},
		{"style attribute", `<div style="background-image: url('/img/inline.png')"></div>`, []string{base + "/img/inline.png"}},
		{"style quoted with spaces", `<p style='background: url( "/img/q.png" )'></p>`, []string{base + "/img/q.png"}},
		{"style data uri and fragment ignored", `<style>.a{background:url(data:image/png;base64,AAAA)} .b{filter:url(#blur)}</style>`, nil},
		{"onclick location href", `<button onclick="location.href='/go/next'">x</button>`, []string{base + "/go/next"}},
		{"onclick window location assign", `<a onmouseover="window.location = &quot;/go/two&quot;">x</a>`, []string{base + "/go/two"}},
		{"onclick location assign and replace", `<b onclick="location.assign('/a/one');location.replace('/a/two')">x</b>`, []string{base + "/a/one", base + "/a/two"}},
		{"onclick window open", `<span onclick="window.open('/popup/page', '_blank')">x</span>`, []string{base + "/popup/page"}},
		{"method calls named open are not navigations", `<a onclick="xhr.open('POST','/api/x')">x</a><b onclick="modal.open('login')">y</b><i onclick="document.open('/doc/x')">z</i>`, nil},
		{"location of another object is not a navigation", `<a onclick="user.location = 'Berlin'">x</a><b onclick="this.map.location='Paris'">y</b>`, nil},
		{"location assign on another object", `<a onclick="store.location.assign('Rome')">x</a>`, nil},
		{"navigation on window document self top parent", `<a onclick="top.location.href='/t/one'">x</a><b onclick="parent.location='/t/two'">y</b><i onclick="self.location.assign('/t/three')">z</i><u onclick="document.location='/t/four'">w</u><s onclick="window.location.replace('/t/five')">v</s>`,
			[]string{base + "/t/five", base + "/t/four", base + "/t/one", base + "/t/three", base + "/t/two"}},
		{"reopen is not open", `<a onclick="reopen('/dialog')">x</a><b onclick="mylocation = '/nav'">y</b><i onclick="xwindow.open('/z')">z</i>`, nil},
		{"whitespace in a navigation", `<a onclick="location . href = '/ws/a'">x</a><b onclick="location.assign ( '/ws/b' )">y</b><i onclick="window . open ('/ws/c')">z</i>`,
			[]string{base + "/ws/a", base + "/ws/b", base + "/ws/c"}},
		{"js string escapes are decoded", `<a onclick="location.href='/go\x2fnext'">x</a><b onclick="location.href='/u\u0073/two'">y</b><i onclick="location.href='\/three'">z</i>`,
			[]string{base + "/go/next", base + "/three", base + "/us/two"}},
		{"css escapes are decoded", `<style>.a{background:url(/img/hero\20 large.png)} @import "/css/theme\2e css"; .b{background:url("/q/a\2f b.png")}</style>`,
			[]string{base + "/css/theme.css", base + "/img/hero%20large.png", base + "/q/a/b.png"}},
		{"social meta key from name when property is another", `<meta property="og:title" name="twitter:url" content="/share/x">`, []string{base + "/share/x"}},
		{"social meta emitted once when both match", `<meta property="og:url" name="twitter:url" content="/share/y">`, []string{base + "/share/y"}},
		{"onload without navigation", `<body onload="init('/not/a/nav')">`, nil},
		{"concatenated expressions are not emitted as a prefix", `<a onclick="location.href='/api/' + 'users'">x</a><b onclick="location.assign('/b/' + id)">y</b><i onclick="window.open('/c/'.concat(x))">z</i><u onclick="location = '/d' + '/e'">w</u>`, nil},
		{"complete literal followed by more statements", `<a onclick="location.href='/ok/one'; return false">x</a><b onclick="window.open('/ok/two')">y</b><i onclick="if (a) { location = '/ok/three' }">z</i>`, []string{base + "/ok/one", base + "/ok/three", base + "/ok/two"}},
		{"newline then a new statement ends the expression", "<a onclick=\"location = '/nl/one'\nreturn false\">x</a><b onclick=\"location.assign('/nl/two') // go\nreturn false\">y</b>", []string{base + "/nl/one", base + "/nl/two"}},
		{"newline then a continuation does not", "<a onclick=\"location = '/nc/one'\n+ id\">x</a><b onclick=\"location.href = '/nc/two'\n  .concat(x)\">y</b>", nil},
		{"comments after the literal are skipped", `<a onclick="location.assign('/cm/one' /* tracking */)">x</a><b onclick="location.assign('/cm/two' /* a */ + id)">y</b><i onclick="location.assign('/cm/three' /* a */ /* b */, x)">z</i>`, []string{base + "/cm/one", base + "/cm/three"}},
		{"line-commented navigations are not emitted", `<a onclick="location='/lc/real' // location='/lc/fake'">x</a><b onclick="location.assign('/lc/two') // go">y</b>`, []string{base + "/lc/real", base + "/lc/two"}},
		{"block-commented navigations are not emitted", `<a onclick="/* location='/bc/hidden' */ location = '/bc/shown'">x</a>`, []string{base + "/bc/shown"}},
		{"navigation right after a block comment", `<a onclick="/* track */location='/adj/ok'">x</a><b onclick="x=1;/* a */window.open('/adj/two')">y</b>`, []string{base + "/adj/ok", base + "/adj/two"}},
		{"regex literals are not comments", `<a onclick="if (/^https?:\/\//.test(v)) location='/rx/next'">x</a><b onclick="return /[/]+\/a/gi.test(v) || location.assign('/rx/two')">y</b>`, []string{base + "/rx/next", base + "/rx/two"}},
		{"line separators end a line comment", "<a onclick=\"// note\u2028location='/ls/one'\">x</a><b onclick=\"// note\u2029location.assign('/ls/two')\">y</b>", []string{base + "/ls/one", base + "/ls/two"}},
		{"javascript url ignored", `<i onclick="location.href='javascript:void(0)'">x</i>`, nil},
		{"og and twitter meta", `<meta property="og:url" content="/share/page"><meta property="og:image" content="https://cdn.example.net/a.png"><meta name="twitter:image" content="/tw/a.png"><meta property="og:title" content="/not/a/url">`,
			[]string{"https://cdn.example.net/a.png", base + "/share/page", base + "/tw/a.png"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, parseHTMLURLs(t, tc.html))
		})
	}
}

// A candidate can contain the letters "url(" itself, and a comment or an
// escaped parenthesis is not syntax. None of them may change which arguments
// image-set() is read from.
func TestCSSImageSetMatchingSurvivesTextThatLooksLikeSyntax(t *testing.T) {
	tests := []struct {
		name string
		css  string
		want []string
	}{
		{
			name: "quoted candidate containing url(",
			css:  `.a{background-image:image-set("img/myurl(1).png" 1x, url("/img/b.png") 2x)}`,
			want: []string{"/img/b.png", "img/myurl(1).png"},
		},
		{
			name: "quote inside a comment",
			css:  `.a{background-image:image-set("img/a.png" 1x)} /* " */ .b{background-image:image-set("img/b.png" 1x)}`,
			want: []string{"img/a.png", "img/b.png"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.ElementsMatch(t, test.want, cssReferenceURLs(test.css))
		})
	}
}

// The CSS scan has to agree with CSS tokenization on where a string, a comment
// and a url token end, or a candidate next to one of them is lost or invented.
func TestCSSReferencesSurviveBrokenAndCommentedText(t *testing.T) {
	tests := []struct {
		name string
		css  string
		want []string
	}{
		{
			name: "unterminated string ends at the newline",
			css:  ".bad{content:'broken\n}.ok{background:url(/ok.png)}",
			want: []string{"/ok.png"},
		},
		{
			name: "a quote inside a comment is not a string",
			css:  `.a{background-image:image-set("a.png" 1x /* " */, "b.png" 2x)}`,
			want: []string{"a.png", "b.png"},
		},
		{
			name: "a comment before a type() argument",
			css:  `.a{background-image:image-set("a.png" type(/* note */ "image/avif"))}`,
			want: []string{"a.png"},
		},
		{
			name: "a line continuation inside a quoted url joins the two halves",
			css:  ".a{background:url(\"/im\\\ng.png\")}",
			want: []string{"/img.png"},
		},
		{
			name: "a line continuation inside an image-set string joins the two halves",
			css:  ".a{background-image:image-set(\"/im\\\ng.png\" 1x)}",
			want: []string{"/img.png"},
		},
		{
			name: "an @import inside a url argument is text",
			css:  ".a{background:url(\"/@import 'fake.css'\")}",
			want: []string{"/@import 'fake.css'"},
		},
		{
			name: "a trailing line continuation leaves no backslash in the url",
			css:  ".a{background:url(\"/img.png\\\n\")}",
			want: []string{"/img.png"},
		},
		{
			name: "a trailing line continuation leaves no backslash in an @import",
			css:  "@import \"/img.css\\\n\";",
			want: []string{"/img.css"},
		},
		{
			name: "a line continuation inside an unquoted url joins the two halves",
			css:  ".a{background:url(/im\\\ng.png)}",
			want: []string{"/img.png"},
		},
		{
			name: "CRLF, CR, and FF line continuations inside quoted urls join the two halves",
			css:  ".a{background:url(\"/im\\\r\ng.png\")} .b{background:url(\"/cr\\\rg.png\")} .c{background:url(\"/ff\\\fg.png\")}",
			want: []string{"/img.png", "/crg.png", "/ffg.png"},
		},
		{
			name: "CRLF line continuation inside image-set string and @import",
			css:  "@import \"/img.css\\\r\n\"; .a{background-image:image-set(\"/im\\\r\ng.png\" 1x)}",
			want: []string{"/img.css", "/img.png"},
		},
		{
			name: "CRLF line continuation inside unquoted url",
			css:  ".a{background:url(/im\\\r\ng.png)}",
			want: []string{"/img.png"},
		},
		{
			name: "hex escape followed by CRLF consumes the entire CRLF terminator",
			css:  ".a{background:url(\"/q/a\\2f\r\nb.png\")}",
			want: []string{"/q/a/b.png"},
		},
		{
			name: "hex escape followed by CR, LF, CRLF, or FF inside image-set preserves string and later URLs",
			css: ".a{background-image:image-set(\"/q/a\\2f\rb.png\" 1x)}" +
				" .b{background-image:image-set(\"/q/c\\2f\nd.png\" 1x)}" +
				" .c{background-image:image-set(\"/q/e\\2f\r\nf.png\" 1x)}" +
				" .d{background-image:image-set(\"/q/g\\2f\fh.png\" 1x)}" +
				" .e{background:url(/after.png)}",
			want: []string{"/q/a/b.png", "/q/c/d.png", "/q/e/f.png", "/q/g/h.png", "/after.png"},
		},
		{
			name: "a /* inside an unquoted url is not a comment",
			css:  `.x{background:url(/img/*logo.png)} .ok{background:image-set("/ok.png" 1x)}`,
			want: []string{"/img/*logo.png", "/ok.png"},
		},
		{
			name: "a comment after a quoted url does not hide later image-set candidates",
			css:  `.x{background:url("/a.png" /* ) ' */)} .ok{background:image-set("/ok.png" 1x)}`,
			want: []string{"/ok.png"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.ElementsMatch(t, test.want, cssReferenceURLs(test.css))
		})
	}
}

// The string and url spans are walked in order rather than searched per match,
// so a long attribute costs one pass instead of one pass per candidate.
func BenchmarkCSSReferenceURLsWithStrings(b *testing.B) {
	for _, n := range []int{2000, 4000, 8000} {
		var sb strings.Builder
		for i := 0; i < n; i++ {
			sb.WriteString(`.a{background:url("/a.png");content:'x'}`)
		}
		css := sb.String()
		b.Run(fmt.Sprintf("pairs_%d", n), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_ = cssReferenceURLs(css)
			}
		})
	}
}

// a long list of quoted image-set arguments must not cost the square of its
// length: the descriptor check reads the preceding token from one pass
func BenchmarkCSSImageSetQuotedArguments(b *testing.B) {
	css := "image-set(" + strings.Repeat("\"x\" ", 20000) + ")"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = cssReferenceURLs(css)
	}
}
