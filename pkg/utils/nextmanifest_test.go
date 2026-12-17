package utils

import (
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
		routes, assets := ParseNextBuildManifest(body)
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
		routes, assets := ParseNextBuildManifest(body)
		require.Equal(t, []string{"/", "/admin/users", "/about", "/api/proxy", "/internal/proxy", "/can't", "/cannot"}, routes, "/about is named only in sortedPages, the rewrites only in __rewrites")
		require.ElementsMatch(t, []string{
			"static/chunks/pages/index-abc.js",
			"static/chunks/pages/admin/users-def.js",
			"static/chunks/pages/post/%5Bid%5D-1.js",
			"static/chunks/1-a.js",
			"static/css/b.css",
		}, assets)
	})
}

func TestParseNextBuildManifestSortedPagesAfterDynamicRoute(t *testing.T) {
	routes, _ := ParseNextBuildManifest(`self.__BUILD_MANIFEST={"/":["static/chunks/a.js"],sortedPages:["/","/post/[id]",'/z',"/zz"]}`)
	require.Equal(t, []string{"/", "/z", "/zz"}, routes)
}

func TestParseNextBuildManifestDevalue(t *testing.T) {
	routes, assets := ParseNextBuildManifest(`self.__BUILD_MANIFEST=function(a){return {"\u002F":["static\u002Fchunks\u002Fa.js"],sortedPages:[a,"\u002F_app","\u002Fabout"]}}("\u002Fx")`)
	require.Equal(t, []string{"/", "/about"}, routes, "escaped slashes are read, and a hoisted parameter does not end the list")
	require.Equal(t, []string{"static/chunks/a.js"}, assets)
}

func TestIsNextBuildManifest(t *testing.T) {
	require.True(t, IsNextBuildManifest("/_next/static/a11e4f97/_buildManifest.js"))
	require.True(t, IsNextBuildManifest("/docs/_next/static/x/_buildManifest.js"))
	require.False(t, IsNextBuildManifest("/static/_buildManifest.js"))
	require.False(t, IsNextBuildManifest("/_next/static/x/_ssgManifest.js"))
}
