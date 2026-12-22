package utils

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWebpackChunks(t *testing.T) {
	t.Run("arrow form with a name map", func(t *testing.T) {
		body := `r.p="/_next/",r.u=e=>"static/chunks/"+(({810:"491293b7"})[e]||e)+"."+({121:"aa87",810:"586b"})[e]+".js",r.miniCssF=e=>"static/css/x.css"`
		files, publicPath, ok := WebpackChunks(body)
		require.Equal(t, []string{"static/chunks/121.aa87.js", "static/chunks/491293b7.586b.js"}, files)
		require.Equal(t, "/_next/", publicPath)
		require.True(t, ok)
	})

	t.Run("function form", func(t *testing.T) {
		body := `s.u=function(e){return(({72:"card"})[e]||e)+"."+({72:"fb8d",9:"0a1b"})[e]+".js"},s.p="https://cdn.example.com/app/"`
		files, publicPath, ok := WebpackChunks(body)
		require.Equal(t, []string{"card.fb8d.js", "9.0a1b.js"}, files)
		require.Equal(t, "https://cdn.example.com/app/", publicPath)
		require.True(t, ok)
	})

	t.Run("unminified arrow block form", func(t *testing.T) {
		body := `__webpack_require__.u = (chunkId) => { // return url for filenames based on template
	return "static/chunks/" + chunkId + "." + {"121":"aa87","810":"586b"}[chunkId] + ".js";
};__webpack_require__.p = "/";`
		files, publicPath, ok := WebpackChunks(body)
		require.Equal(t, []string{"static/chunks/121.aa87.js", "static/chunks/810.586b.js"}, files)
		require.Equal(t, "/", publicPath)
		require.True(t, ok)
	})

	t.Run("unparenthesized maps and numeric values", func(t *testing.T) {
		files, _, _ := WebpackChunks(`n.u=e=>({3794:"ios"}[e]||e)+".chunk."+{13:"1045ef",3794:123}[e]+".js"`)
		require.Equal(t, []string{"13.chunk.1045ef.js", "ios.chunk.123.js"}, files)
	})

	t.Run("publicPath set from a global is not trusted", func(t *testing.T) {
		body := `s.u=function(e){return e+"."+{1:"ab"}[e]+".js"},s.p="";setup(function(){s.p=window.__public_path__})`
		files, _, ok := WebpackChunks(body)
		require.Equal(t, []string{"1.ab.js"}, files)
		require.False(t, ok)
	})

	t.Run("another object's p is not the publicPath", func(t *testing.T) {
		_, _, ok := WebpackChunks(`o.p=2;s.u=e=>e+".js"`)
		require.False(t, ok)
	})

	t.Run("single-quoted publicPath", func(t *testing.T) {
		_, publicPath, ok := WebpackChunks(`r.u=e=>e+".js",r.p='https://cdn.example/assets/'`)
		require.True(t, ok)
		require.Equal(t, "https://cdn.example/assets/", publicPath)
	})

	t.Run("publicPath built from a literal and a global is not trusted", func(t *testing.T) {
		_, _, ok := WebpackChunks(`r.u=e=>e+".js",r.p="https://cdn.example/assets/"+window.prefix`)
		require.False(t, ok)
	})

	t.Run("a prefix of a longer expression yields nothing", func(t *testing.T) {
		files, _, _ := WebpackChunks(`r.u=e=>({7:"ab"})[e]?e+".js":e+".mjs",r.p="/assets/"`)
		require.Empty(t, files)
	})

	t.Run("publicPath continued on the next line is not trusted", func(t *testing.T) {
		_, _, ok := WebpackChunks("r.u=e=>e+\".js\",r.p = \"https://cdn.example/assets/\"\n  + window.prefix;")
		require.False(t, ok)
	})

	t.Run("a comma in a function body is the comma operator", func(t *testing.T) {
		files, _, _ := WebpackChunks(`s.u=function(e){return ({7:"ab"})[e],e+".js"},s.p="/assets/"`)
		require.Empty(t, files)
	})

	t.Run("a shape it does not know yields nothing", func(t *testing.T) {
		files, _, _ := WebpackChunks(`r.u=e=>lookup(e)+".js"`)
		require.Empty(t, files)
		files, _, _ = WebpackChunks(`var x = 1;`)
		require.Empty(t, files)
	})

	t.Run("chunk id count is bounded", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(`a.u=e=>e+"."+{`)
		for i := 0; i < 5000; i++ {
			if i > 0 {
				b.WriteString(",")
			}
			fmt.Fprintf(&b, `%d:"a"`, i)
		}
		b.WriteString(`}[e]+".js"`)
		files, _, _ := WebpackChunks(b.String())
		require.Empty(t, files)
	})

	t.Run("string literal length is bounded", func(t *testing.T) {
		body := `a.u=e=>"` + strings.Repeat("A", 1000) + `"+e+"."+{1:"a"}[e]+".js"`
		files, _, _ := WebpackChunks(body)
		require.Empty(t, files)
	})

	t.Run("unrelated .u function before webpack runtime is skipped", func(t *testing.T) {
		body := `a.u=function(t){return t.toUpperCase()};r.p="/_next/",r.u=e=>"static/chunks/"+({121:"aa87",810:"586b"})[e]+".js"`
		files, publicPath, ok := WebpackChunks(body)
		require.Equal(t, []string{"static/chunks/aa87.js", "static/chunks/586b.js"}, files)
		require.Equal(t, "/_next/", publicPath)
		require.True(t, ok)
	})

	t.Run("trivial identity .u arrow before webpack runtime does not shadow chunk map", func(t *testing.T) {
		body := `a.u=e=>e;r.p="/_next/",r.u=e=>"static/chunks/"+({121:"aa87"})[e]+".js"`
		files, publicPath, ok := WebpackChunks(body)
		require.Equal(t, []string{"static/chunks/aa87.js"}, files)
		require.Equal(t, "/_next/", publicPath)
		require.True(t, ok)
	})

	t.Run("fallback publicPath picks first valid empty candidate", func(t *testing.T) {
		body := `a.u=e=>e;b.u=e=>e+".js";b.p="/assets/";c.u=e=>e+".js";c.p="/other/"`
		files, publicPath, ok := WebpackChunks(body)
		require.Empty(t, files)
		require.Equal(t, "/assets/", publicPath)
		require.True(t, ok)
	})

	t.Run("many empty candidates and unterminated objects on large bundle stay bounded", func(t *testing.T) {
		pad := strings.Repeat("x", 1<<20)
		// 100 empty candidates ahead of a 1 MiB body + real runtime
		body := strings.Repeat("a.u=e=>e;", 100) + pad + `;r.p="/_next/",r.u=e=>"static/chunks/"+({121:"aa87"})[e]+".js"`
		files, publicPath, ok := WebpackChunks(body)
		require.Equal(t, []string{"static/chunks/aa87.js"}, files)
		require.Equal(t, "/_next/", publicPath)
		require.True(t, ok)

		// Unterminated object literals must not scan the whole body per candidate
		badObj := strings.Repeat("a.u=e=>{", 1024) + pad
		files, _, ok = WebpackChunks(badObj)
		require.Empty(t, files)
		require.False(t, ok)

		// Distinct empty runtimes with no files still do a single publicPath pass
		var distinct strings.Builder
		for i := 0; i < 128; i++ {
			fmt.Fprintf(&distinct, "r%d.u=e=>e;", i)
		}
		distinct.WriteString(pad)
		distinct.WriteString(`;r42.p="/cdn/"`)
		files, publicPath, ok = WebpackChunks(distinct.String())
		require.Empty(t, files)
		require.Equal(t, "/cdn/", publicPath)
		require.True(t, ok)
	})

	t.Run("arrow block header comment scanning stays bounded across candidates", func(t *testing.T) {
		// Unterminated long // comment after repeated .u=e=>{// candidates must not rescan
		// the body and still lets a trailing webpack runtime be discovered.
		longCommentWithRuntime := strings.Repeat("a.u=e=>{//", 64) + strings.Repeat("x", 1<<20) + "\n};" +
			`r.p="/_next/",r.u=e=>"static/chunks/"+({121:"aa87"})[e]+".js"`
		files, publicPath, ok := WebpackChunks(longCommentWithRuntime)
		require.Equal(t, []string{"static/chunks/aa87.js"}, files)
		require.Equal(t, "/_next/", publicPath)
		require.True(t, ok)

		// 1024 repeated .u=e=>{// candidates ahead of a large body stay bounded.
		longCommentMax := strings.Repeat("a.u=e=>{//", 1024) + strings.Repeat("x", 5<<20) + "\n};"
		files, _, ok = WebpackChunks(longCommentMax)
		require.Empty(t, files)
		require.False(t, ok)

		// Many short // comment lines across repeated candidates must stay bounded.
		manyShort := strings.Repeat("a.u=e=>{// c\n", 2048) + strings.Repeat("// short comment\n", 10000) + "};"
		files, _, ok = WebpackChunks(manyShort)
		require.Empty(t, files)
		require.False(t, ok)

		// Valid arrow-block header with multiple short // comment lines still parses.
		validBlock := `__webpack_require__.u = (chunkId) => {
	// webpack chunk filename template
	// generated by SplitChunksPlugin
	// another short comment
	return "static/chunks/" + chunkId + "." + {"121":"aa87","810":"586b"}[chunkId] + ".js";
};__webpack_require__.p = "/assets/";`
		files, publicPath, ok = WebpackChunks(validBlock)
		require.Equal(t, []string{"static/chunks/121.aa87.js", "static/chunks/810.586b.js"}, files)
		require.Equal(t, "/assets/", publicPath)
		require.True(t, ok)
	})

	t.Run("valid arrow block header with large comments", func(t *testing.T) {
		prefix := "__webpack_require__.u = (chunkId) => {\n"
		suffix := "\treturn \"static/chunks/\" + chunkId + \".\" + {\"121\":\"aa87\"}[chunkId] + \".js\";\n};__webpack_require__.p = \"/assets/\";"
		cases := []struct {
			name   string
			header string
		}{
			{"many short comment lines", strings.Repeat("\t// short comment line here\n", 100)},
			{"long comment line", "\t// " + strings.Repeat("x", 2048) + "\n"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				files, publicPath, ok := WebpackChunks(prefix + tc.header + suffix)
				require.Equal(t, []string{"static/chunks/121.aa87.js"}, files)
				require.Equal(t, "/assets/", publicPath)
				require.True(t, ok)
			})
		}
	})
}

func TestWebpackChunksRejectsOversizedExpression(t *testing.T) {
	var ids strings.Builder
	for i := 0; i < 2000; i++ {
		ids.WriteString(`,` + strings.Repeat("1", 1) + `0` + string(rune('0'+i%10)) + `:"a"`)
	}
	chain := `a.u=e=>{1:"a"` + ids.String() + `}[e]` + strings.Repeat(`+"x"`, 20000) + `;`
	files, _, ok := WebpackChunks(chain)
	require.False(t, ok)
	require.Zero(t, len(files))

	nested := `a.u=e=>` + strings.Repeat("(", 100000) + `{7:"ab"}[e]` + strings.Repeat(")", 100000) + `;`
	files, _, ok = WebpackChunks(nested)
	require.False(t, ok)
	require.Zero(t, len(files))
}
