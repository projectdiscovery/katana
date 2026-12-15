package utils

import (
	"testing"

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
	})

	t.Run("a path key outside a route config is ignored", func(t *testing.T) {
		body := `document.cookie=serialize({path:"/",domain:d}),fetch({path:"/api/v1/items",method:"GET"}),{path:"/static/x.svg",fill:"#000"}`
		require.Empty(t, SPARoutes(body))
	})

	t.Run("full urls and query strings are not routes", func(t *testing.T) {
		require.Empty(t, SPARoutes(`{path:"https://x.example/a",component:A},{path:"a?b=1",component:B},{path:"a b",component:C}`))
	})
}
