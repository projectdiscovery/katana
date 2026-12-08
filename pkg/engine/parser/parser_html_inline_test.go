package parser

import (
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
		{"onload without navigation", `<body onload="init('/not/a/nav')">`, nil},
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
