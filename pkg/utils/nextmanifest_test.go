package utils

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseNextBuildManifest(t *testing.T) {
	t.Run("plain object", func(t *testing.T) {
		body := `self.__BUILD_MANIFEST = {
  "/": ["static/chunks/1_8-_2kkz13j1.js"],
  "/__front-admin": ["static/chunks/3aqvcv7kzmpsc.js", "static/css/a1.css"],
  "/__front-admin/[...pathname]": ["static/chunks/10ztj-ecpb5p_.js"],
  "/_app": ["static/chunks/app.js"],
  "/_error": ["static/chunks/1_8-_2kkz13j1.js"]
};`
		routes, _, assets := ParseNextBuildManifest(body)
		require.Equal(t, []string{"/", "/__front-admin"}, routes)
		require.Equal(t, []string{
			"static/chunks/1_8-_2kkz13j1.js",
			"static/chunks/3aqvcv7kzmpsc.js",
			"static/css/a1.css",
			"static/chunks/10ztj-ecpb5p_.js",
			"static/chunks/app.js",
		}, assets)
	})

	t.Run("minified function", func(t *testing.T) {
		body := `self.__BUILD_MANIFEST=function(s,c){return{__rewrites:{afterFiles:[{has:void 0,source:"/api/proxy",destination:"/internal/proxy"},{source:"/can't",destination:'/cannot'},{has:s,source:"/docs/:path*",destination:"/help/:path*"}],beforeFiles:[],fallback:[{source:"/(.*)",destination:"https://legacy.example.com/$1"}]},"/":[s,"static/chunks/pages/index-abc.js"],"/admin/users":[s,c,"static/chunks/pages/admin/users-def.js"],"/post/[id]":["static/chunks/pages/post/%5Bid%5D-1.js"],sortedPages:["/","/_app","/about","/admin/users","/post/[id]"]}}("static/chunks/1-a.js","static/css/b.css"),self.__BUILD_MANIFESTCB&&self.__BUILD_MANIFESTCB();`
		routes, rewrites, assets := ParseNextBuildManifest(body)
		require.Equal(t, []string{"/", "/admin/users", "/about"}, routes, "/about is named only in sortedPages")
		require.Equal(t, []string{"/api/proxy", "/internal/proxy", "/can't", "/cannot"}, rewrites)
		require.ElementsMatch(t, []string{
			"static/chunks/pages/index-abc.js",
			"static/chunks/pages/admin/users-def.js",
			"static/chunks/pages/post/%5Bid%5D-1.js",
			"static/chunks/1-a.js",
			"static/css/b.css",
		}, assets)
	})

	t.Run("literal rewrite paths and absolute destinations", func(t *testing.T) {
		body := `self.__BUILD_MANIFEST={__rewrites:{beforeFiles:[{source:"/api/proxy",destination:"/internal/proxy"},{source:"/tenant",destination:"https://api.example.com/:tenant"},{source:"/port",destination:"https://api.example.com:8443/v1?x=1"},{source:"/bare",destination:"https://bare.example.com"},{source:"/legacy",destination:"https://legacy.example.com/$1"},{source:"/(.*)",destination:"/new/$1"},{source:"/old/:id",destination:"/new?ref=:id"},{source:"/old/:slug",destination:"/new?slug=:slug"},{source:"/query",destination:"https://api.example.com/v1?next=https://other.example"},{source:"/clock",destination:"/clock?at=12:30"},{source:"/old/:slug",destination:"/new?ref=post_:slug"},{source:"/old/:slug",destination:"/new?ref=post:slug"},{source:"/old/:slug",destination:"/new?ref=v2:slug"},{source:"/old/:id",destination:"https://example.com/filter?q=site:example.com"},{source:"/search",destination:"https://example.com/search?q=site:example.com"},{source:"/lookup",destination:"https://example.com/lookup?filter=type:page"},{source:"/docs",destination:"/docs#install"},{source:"/fragment",destination:"https://example.com/page?a=1#b:c"},{source:"/give",destination:"/give/$5"},{source:"/can't",destination:"/won't"}],afterFiles:[],fallback:[]},"/":["static/chunks/a.js"]};`
		routes, rewrites, _ := ParseNextBuildManifest(body)
		require.Equal(t, []string{"/"}, routes)
		require.ElementsMatch(t, []string{
			"/api/proxy",
			"/internal/proxy",
			"/tenant",
			"/port",
			"https://api.example.com:8443/v1?x=1",
			"/bare",
			"https://bare.example.com",
			"/legacy",
			"/query",
			"https://api.example.com/v1?next=https://other.example",
			"/clock",
			"/clock?at=12:30",
			"https://example.com/filter?q=site:example.com",
			"/search",
			"https://example.com/search?q=site:example.com",
			"/lookup",
			"https://example.com/lookup?filter=type:page",
			"/docs",
			"/docs#install",
			"/fragment",
			"https://example.com/page?a=1#b:c",
			"/give",
			"/give/$5",
			"/can't",
			"/won't",
		}, rewrites)
	})

	t.Run("has condition captures filter query placeholders", func(t *testing.T) {
		body := `self.__BUILD_MANIFEST={__rewrites:{beforeFiles:[{has:[{type:"header",key:"x-authorized",value:"(?<authorized>yes|true)"}],source:"/home",destination:"/dashboard?authorized=:authorized"},{has:[{type:"query",key:"page"}],source:"/specific",destination:"/other?page=:page"},{has:[{type:"header",key:"x-authorized",value:"(?<authorized>yes|true)"}],source:"/home",destination:"/dashboard?ref=post_:authorized"},{has:[{type:"query",key:"page"}],source:"/paged",destination:"/other?ref=v2:page"}],afterFiles:[],fallback:[]},"/":["static/chunks/a.js"]};`
		routes, rewrites, _ := ParseNextBuildManifest(body)
		routes = append(routes, rewrites...)
		require.Equal(t, []string{"/", "/home", "/specific", "/paged"}, routes)
	})

	t.Run("has conditions stay scoped to their rewrite", func(t *testing.T) {
		body := `self.__BUILD_MANIFEST={__rewrites:{beforeFiles:[{has:[{type:"query",key:"page"}],source:"/blog",destination:"/blog?page=:page"},{has:[{type:"header",key:"x-authorized",value:"(?<authorized>yes|true)"}],source:"/home",destination:"/dashboard?ref=post_:authorized"},{source:"/lookup",destination:"https://example.com/lookup?filter=type:page"},{source:"/posts",destination:"https://example.com/posts?ref=post:authorized"}],afterFiles:[],fallback:[]},"/":["static/chunks/a.js"]};`
		routes, rewrites, _ := ParseNextBuildManifest(body)
		routes = append(routes, rewrites...)
		require.ElementsMatch(t, []string{"/", "/blog", "/home", "/lookup", "https://example.com/lookup?filter=type:page", "/posts", "https://example.com/posts?ref=post:authorized"}, routes)
	})

	t.Run("escaped has captures filter query placeholders", func(t *testing.T) {
		body := `self.__BUILD_MANIFEST={__rewrites:{beforeFiles:[{has:[{type:"header",key:"x-authorized",value:"(?\u003Cauthorized\u003Eyes|true)"}],source:"/home",destination:"/dashboard?ref=post_:authorized"},{has:[{type:"header",key:"x-lower",value:"(?\u003clower\u003eyes|true)"}],source:"/lower",destination:"/lower?ref=post_:lower"}],afterFiles:[],fallback:[]},"/":["static/chunks/a.js"]};`
		routes, rewrites, _ := ParseNextBuildManifest(body)
		routes = append(routes, rewrites...)
		require.Equal(t, []string{"/", "/home", "/lower"}, routes)
	})

	t.Run("literal query colons stay in known routes", func(t *testing.T) {
		body := `self.__BUILD_MANIFEST={__rewrites:{beforeFiles:[{source:"/dns",destination:"/dns?host=fe80::cafe"},{source:"/old/:id",destination:"/v6?host=fe80::cafe"}],afterFiles:[],fallback:[]},"/":["static/chunks/a.js"]};`
		routes, rewrites, _ := ParseNextBuildManifest(body)
		routes = append(routes, rewrites...)
		require.ElementsMatch(t, []string{"/", "/dns", "/dns?host=fe80::cafe", "/v6?host=fe80::cafe"}, routes)
	})

	t.Run("hoisted rewrite source filters query placeholders", func(t *testing.T) {
		body := `self.__BUILD_MANIFEST=function(a){return{__rewrites:{beforeFiles:[{source:a,destination:"/new?slug=:slug"}],afterFiles:[],fallback:[]},"/":["static/chunks/a.js"]}}("/old/:slug");`
		routes, rewrites, _ := ParseNextBuildManifest(body)
		routes = append(routes, rewrites...)
		require.Equal(t, []string{"/"}, routes)
	})
}

func TestParseNextBuildManifestRewriteScansSourceOnce(t *testing.T) {
	var source strings.Builder
	source.WriteString("/old")
	for i := 0; i < 500; i++ {
		fmt.Fprintf(&source, "/:p%d", i)
	}
	var body strings.Builder
	body.WriteString(`self.__BUILD_MANIFEST={__rewrites:{beforeFiles:[{source:"`)
	body.WriteString(source.String())
	body.WriteString(`",destination:"/new?x=site:q"}`)
	for i := 0; i < 100; i++ {
		body.WriteString(`,{source:a,destination:"/new?x=site:q"}`)
	}
	body.WriteString(`]},"/":["static/chunks/a.js"]};`)
	manifest := body.String()
	allocs := testing.AllocsPerRun(5, func() {
		ParseNextBuildManifest(manifest)
	})
	require.Less(t, allocs, 20000.0)
}

func TestNextBuildManifestRouteBasePath(t *testing.T) {
	body := `self.__BUILD_MANIFEST={__rewrites:{beforeFiles:[{source:"/assets/_next/:path+",destination:"/_next/:path+"}]}};`
	require.Empty(t, NextBuildManifestRouteBasePath(body, "/assets"))

	body = `self.__BUILD_MANIFEST={__rewrites:{beforeFiles:[{has:void 0,source:"\u002Fassets\u002F_next\u002F:path+",destination:"\u002Fdocs\u002F_next\u002F:path+"}]}};`
	require.Equal(t, "/docs", NextBuildManifestRouteBasePath(body, "/assets"))

	require.Equal(t, "/docs", NextBuildManifestRouteBasePath(`self.__BUILD_MANIFEST={"/":["static/chunks/a.js"]}`, "/docs"))
}

func TestParseNextBuildManifestSortedPagesAfterDynamicRoute(t *testing.T) {
	routes, _, _ := ParseNextBuildManifest(`self.__BUILD_MANIFEST={"/":["static/chunks/a.js"],sortedPages:["/","/post/[id]",'/z',"/zz"]}`)
	require.Equal(t, []string{"/", "/z", "/zz"}, routes)
}

func TestParseNextBuildManifestDevalue(t *testing.T) {
	routes, _, assets := ParseNextBuildManifest(`self.__BUILD_MANIFEST=function(a){return {"\u002F":["static\u002Fchunks\u002Fa.js"],sortedPages:[a,"\u002F_app","\u002Fabout"]}}("\u002Fx")`)
	require.Equal(t, []string{"/", "/about"}, routes, "escaped slashes are read, and a hoisted parameter does not end the list")
	require.Equal(t, []string{"static/chunks/a.js"}, assets)
}

func TestIsNextBuildManifest(t *testing.T) {
	require.True(t, IsNextBuildManifest("/_next/static/a11e4f97/_buildManifest.js"))
	require.True(t, IsNextBuildManifest("/docs/_next/static/x/_buildManifest.js"))
	require.False(t, IsNextBuildManifest("/static/_buildManifest.js"))
	require.False(t, IsNextBuildManifest("/_next/static/x/_ssgManifest.js"))
}

func TestParseNextBuildManifestDestinationBeforeSource(t *testing.T) {
	// destination before source in the same rewrite object must still see source's params
	body := `self.__BUILD_MANIFEST={rewrites:{beforeFiles:[{destination:"/users/$id",source:"/u/:id"},{destination:"/search?q=:id",source:"/find/:id"},{destination:"/docs?filter=:literal",source:"/d"},{destination:"/ok",source:"/old"},{destination:"/give/$5",has:[{type:"query",key:"q",value:"source:'/u/:id'"}],source:"/give"}],afterFiles:[],fallback:[]}};`
	_, rewrites, _ := ParseNextBuildManifest(body)
	require.Equal(t, []string{"/docs?filter=:literal", "/d", "/ok", "/old", "/give/$5", "/give"}, rewrites)
}
