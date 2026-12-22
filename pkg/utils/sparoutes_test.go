package utils

import (
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/require"
)

func TestSPARoutes(t *testing.T) {
	t.Run("angular", func(t *testing.T) {
		body := "var pN=[{path:`administration`,component:Xe,canActivate:[Fe]},{path:`track-result/new`,component:gc},{path:`search`,component:Ls},{path:`order/:id`,component:Oc},{path:``,redirectTo:`search`,pathMatch:`full`},{path:`**`,component:Ls}];var w0=ul.forRoot(pN,{useHash:!0});"
		require.Equal(t, []string{"administration", "track-result/new", "search"}, SPARoutes(body))
	})

	t.Run("a child route is joined to its parent", func(t *testing.T) {
		body := "[{path:`privacy-security`,component:Iu,children:[{path:`privacy-policy`,component:Dg},{path:`change-password`,component:ku}]},{path:`basket`,component:B},{path:``,component:L,children:[{path:`home`,component:H}]},{path:`user/:id`,component:U,children:[{path:`edit`,component:E}]},{path:`a`,component:A,data:{s:`]}`},children:[{path:`b`,component:B}]}]"
		require.Equal(t, []string{"privacy-security", "privacy-security/privacy-policy", "privacy-security/change-password", "basket", "home", "a", "a/b"}, SPARoutes(body))
	})

	t.Run("children of a route that was not recognized are skipped, not lifted to the top", func(t *testing.T) {
		body := "[{path:`admin`,data:{},children:[{path:`settings`,component:S}]},{path:`home`,component:H}]"
		require.Equal(t, []string{"home"}, SPARoutes(body))
	})

	t.Run("comments and spacing do not break nesting", func(t *testing.T) {
		body := "[{path:`admin`,component:A,/* } */children : [{path:`settings`,component:S}]},{path:`a`,component:A, // ]\nchildren:[{path:`b`,component:B}]}]"
		require.Equal(t, []string{"admin", "admin/settings", "a", "a/b"}, SPARoutes(body))
	})

	t.Run("an interpolated template path is not static", func(t *testing.T) {
		require.Equal(t, []string{"settings"}, SPARoutes("[{path:`user/${id}`,component:A},{path:`settings`,component:S}]"))
	})

	t.Run("vue", func(t *testing.T) {
		body := `const r=createRouter({history:h(),routes:[{path:"/",name:"home",component:H},{path:"/about",name:"about",component:()=>import("./About-1.js")},{path:'/user/:id',component:U},{path:"/:pathMatch(.*)*",component:N}]})`
		require.Equal(t, []string{"about"}, SPARoutes(body))
	})

	t.Run("react router", func(t *testing.T) {
		body := `n([{path:"/",element:a(L,{}),children:[{path:"settings",element:a(S,{})},{path:"/billing/invoices",lazy:()=>import("./i.js")},{index:!0,element:a(D,{})}]}])`
		require.Equal(t, []string{"settings", "billing/invoices"}, SPARoutes(body), "an absolute child path is not joined")
	})

	t.Run("escaped slashes", func(t *testing.T) {
		slash := `\` + "u002F"
		require.Equal(t, []string{"a/b"}, SPARoutes(`{path:"`+slash+`a`+slash+`b",component:A}`))
		require.Equal(t, []string{"c/d"}, SPARoutes(`{path:"\/c\/d",component:A}`))
	})

	t.Run("regex literals do not break nesting", func(t *testing.T) {
		body := `const r=[{path:"admin",component:A,beforeEnter:t=>/\/$/.test(t.path),props:s=>s.replace(/'/g,""),children:[{path:"users",component:()=>s.replace(/\/+$/,"")}]},{path:"public",component:P}]`
		require.Equal(t, []string{"admin", "admin/users", "public"}, SPARoutes(body))
	})

	t.Run("unclosed regex classes stay linear", func(t *testing.T) {
		body := strings.Repeat("/[", 50000) + `{path:"a",component:A}`
		require.Equal(t, []string{"a"}, SPARoutes(body))
	})

	t.Run("react router jsx and pathless layouts", func(t *testing.T) {
		jsx := `jsxs(Routes,{children:[jsx(Route,{path:"dashboard",element:jsx(D,{})}),jsxs(Route,{path:"/admin",element:jsx(A,{}),children:[jsx(Route,{path:"users",element:jsx(U,{})})]})]})`
		require.Equal(t, []string{"dashboard", "admin", "admin/users"}, SPARoutes(jsx))

		layout := `createBrowserRouter([{element:jsx(Layout,{}),children:[{path:"login",element:jsx(L,{})},{path:"register",element:jsx(R,{})}]},{path:"/app",element:jsx(App,{}),children:[{element:jsx(Inner,{}),children:[{path:"team",element:jsx(T,{})},{path:"/global",element:jsx(G,{})}]}]}])`
		require.Equal(t, []string{"login", "register", "app", "app/team", "global"}, SPARoutes(layout))
	})

	t.Run("absolute child clears orphaned state", func(t *testing.T) {
		body := `[{path:"admin",data:{},children:[{path:"/billing",component:B,children:[{path:"invoices",component:I}]}]}]`
		require.Equal(t, []string{"billing", "billing/invoices"}, SPARoutes(body))
	})

	t.Run("trailing slash on parent joins relative child", func(t *testing.T) {
		body := `[{path:"/admin/",component:A,children:[{path:"settings",component:S}]}]`
		require.Equal(t, []string{"admin/", "admin/settings"}, SPARoutes(body))
	})

	t.Run("returned routes do not pin bundle memory", func(t *testing.T) {
		body := strings.Repeat("x", 1<<16) + `[{path:"secret",component:A}]`
		routes := SPARoutes(body)
		require.Equal(t, []string{"secret"}, routes)
		start := uintptr(unsafe.Pointer(unsafe.StringData(body)))
		end := start + uintptr(len(body))
		ptr := uintptr(unsafe.Pointer(unsafe.StringData(routes[0])))
		require.False(t, ptr >= start && ptr < end, "route should not reference bundle backing array")
	})

	t.Run("deeply nested routes stop growing past maxSPARouteLen", func(t *testing.T) {
		seg := `{path:"` + strings.Repeat("a", 100) + `",component:A,children:[`
		const levels = 30
		body := strings.Repeat(seg, levels) + strings.Repeat("]}", levels)
		routes := SPARoutes(body)
		require.NotEmpty(t, routes)
		require.Less(t, len(routes), levels)
		for _, r := range routes {
			require.LessOrEqual(t, len(r), maxSPARouteLen)
		}
	})

	t.Run("a path key outside a route config is ignored", func(t *testing.T) {
		body := `document.cookie=serialize({path:"/",domain:d}),fetch({path:"/api/v1/items",method:"GET"}),{path:"/static/x.svg",fill:"#000"}`
		require.Empty(t, SPARoutes(body))
	})

	t.Run("full urls and query strings are not routes", func(t *testing.T) {
		require.Empty(t, SPARoutes(`{path:"https://x.example/a",component:A},{path:"a?b=1",component:B},{path:"a b",component:C}`))
	})
}
