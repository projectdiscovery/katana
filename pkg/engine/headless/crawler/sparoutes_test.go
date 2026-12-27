package crawler

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/stretchr/testify/require"
)

func TestSPARoutesCollect(t *testing.T) {
	result := func(rawURL, contentType, body string) *output.Result {
		return &output.Result{
			Request:  &navigation.Request{URL: rawURL},
			Response: &navigation.Response{Headers: map[string]string{"content-type": contentType}, Body: body},
		}
	}
	const config = `[{path:"a",component:A},{path:"b",component:B}]`
	inScope := func(u string) bool { return strings.HasPrefix(u, "https://app.example/") }

	var routes spaRoutes
	routes.collect(result("https://app.example/main.js", "", config), inScope)
	routes.collect(result("https://app.example/bundle", "text/javascript; charset=utf-8", `[{path:"b",component:B},{path:"c",component:C}]`), inScope)
	routes.collect(result("https://cdn.other.example/main.js", "application/javascript", `[{path:"foreign",component:F}]`), inScope)
	routes.collect(result("https://app.example/", "text/html", `<script>[{path:"inline",component:I}]</script>`), inScope)
	gotRoutes, gotScripts := routes.drainWithScripts()
	require.Equal(t, []string{"a", "b", "b", "c"}, gotRoutes, "routes come from in-scope scripts")
	require.Equal(t, []string{"https://app.example/main.js", "https://app.example/main.js", "https://app.example/bundle", "https://app.example/bundle"}, gotScripts,
		"each route keeps the script that declared it")
	require.Empty(t, routes.drain())

	routes.collect(result("https://app.example/main.js", "", config), inScope)
	require.Empty(t, routes.drain(), "a script already read is not read again")

	var dropped spaRoutes
	dropped.collect(result("https://app.example/main.js", "", config), inScope)
	dropped.collect(result("https://app.example/other.js", "", `[{path:"c",component:C}]`), inScope)
	dropped.discard()
	dropped.collect(result("https://app.example/main.js", "", config), inScope)
	require.Equal(t, []string{"a", "b"}, dropped.drain(), "a script whose pending routes were dropped is read again")
	dropped.collect(result("https://app.example/other.js", "", `[{path:"c",component:C}]`), inScope)
	require.Equal(t, []string{"c"}, dropped.drain(), "every dropped script is read again")
	dropped.collect(result("https://app.example/main.js", "", config), inScope)
	require.Empty(t, dropped.drain(), "a drained script stays read")
}

func TestRouterBase(t *testing.T) {
	hidden := []string{"hidden"}
	require.Equal(t, "https://app.example/", routerBase("", "https://app.example/users/42", []string{"https://app.example/app.js"}, hidden), "without <base> a route is absolute")
	require.Equal(t, "https://app.example/", routerBase("", "https://app.example/users/42", nil, hidden))
	require.Equal(t, "https://app.example/app/", routerBase("https://app.example/app/", "https://app.example/app/users/42", nil, hidden))
	var rootPage spaRoutes
	require.Equal(t, []string{"https://app.example/hidden"},
		inputsOf(rootPage.actions(false, nil, hidden, "https://app.example/",
			routerBase("", "https://app.example/", []string{"https://app.example/app.js"}, hidden))),
		"a root page with a script keeps the origin")

	// an app built for a subpath serves its bundle there, with no <base>
	bundle := []string{"https://app.example/app/assets/index-1a2b.js"}
	require.Equal(t, "https://app.example/app/", routerBase("", "https://app.example/app/", bundle, hidden))
	require.Equal(t, "https://app.example/app/", routerBase("", "https://app.example/app", bundle, hidden))
	require.Equal(t, "https://app.example/app/", routerBase("", "https://app.example/app/users/42", bundle, hidden))
	require.Equal(t, "https://app.example/", routerBase("", "https://app.example/users/42", []string{"https://app.example/assets/index.js"}, hidden))
	require.Equal(t, "https://app.example/app/", routerBase("", "https://app.example/app/users/42", []string{"https://app.example/vendor/lib.js", "https://app.example/app/main.js"}, hidden),
		"the script that shares the most with the page names the base")
	require.Equal(t, "https://app.example/", routerBase("", "https://app.example/app/", []string{"https://cdn.example/app/main.js"}, hidden),
		"a script on another host says nothing of the page's base")
	require.Equal(t, "https://app.example/admin/", routerBase("https://app.example/admin/", "https://app.example/app/users/42", bundle, hidden),
		"a base element wins over a script-derived base")

	// routes from a root-hosted script next to a subpath bundle keep the root
	var mixed spaRoutes
	require.Equal(t, []string{"https://app.example/app/hidden", "https://app.example/settings"},
		inputsOf(mixed.actionsByScript(false, nil,
			[]string{"hidden", "settings"},
			[]string{"https://app.example/app/assets/index.js", "https://app.example/shared.js"},
			"https://app.example/app/users/42", "")),
		"each route resolves against the base of the script that declared it")

	// an app mounted two folders deep keeps its own folder as the base
	crmBundle := []string{"https://h/apps/crm/main.js"}
	require.Equal(t, "https://h/apps/crm/", routerBase("", "https://h/apps/crm/users", crmBundle, hidden))
	require.Equal(t, "https://h/apps/crm/", routerBase("", "https://h/apps/crm/", crmBundle, hidden))

	// a page inside the bundle's assets folder still resolves under the app base
	assetsBundle := []string{"https://app.example/app/assets/index.js"}
	require.Equal(t, "https://app.example/app/", routerBase("", "https://app.example/app/assets/", assetsBundle, hidden))
	require.Equal(t, "https://app.example/app/", routerBase("", "https://app.example/app/assets/users/42", assetsBundle, hidden))
	var assetsApp spaRoutes
	require.Equal(t, []string{"https://app.example/app/hidden", "https://app.example/app/assets"},
		inputsOf(assetsApp.actions(false, nil, []string{"hidden", "assets"}, "https://app.example/app/assets/",
			routerBase("", "https://app.example/app/assets/", assetsBundle, []string{"hidden", "assets"}))))
	require.Equal(t, "https://app.example/app/assets/", routerBase("", "https://app.example/app/assets/users/42",
		[]string{"https://app.example/app/assets/assets/index.js"}, hidden),
		"a subpath named assets keeps its base when the bundle sits one folder deeper")

	// percent-encoded folders keep their escaping when the base is built
	encodedPage := "https://app.example/sale/100%25-off/products"
	encodedBundle := []string{"https://app.example/sale/100%25-off/assets/main.js"}
	require.Equal(t, "https://app.example/sale/100%25-off/", routerBase("", encodedPage, encodedBundle, hidden))
	var escaped spaRoutes
	require.Equal(t, []string{"https://app.example/sale/100%25-off/hidden"},
		inputsOf(escaped.actions(false, nil, hidden, encodedPage, routerBase("", encodedPage, encodedBundle, hidden))))
	require.Equal(t, "https://app.example/team%23one/", routerBase("", "https://app.example/team%23one/",
		[]string{"https://app.example/team%23one/main.js"}, hidden))

	// an app at the root whose bundle sits in a folder named like its routes
	rootBundle := []string{"https://app.example/admin/main.js"}
	adminRoutes := []string{"admin/users", "admin/settings"}
	require.Equal(t, "https://app.example/", routerBase("", "https://app.example/admin/users", rootBundle, adminRoutes),
		"routes that name the shared folder are full paths from the origin")
	require.Equal(t, "https://app.example/", routerBase("", "https://app.example/admin", rootBundle, []string{"admin"}))
	require.Equal(t, "https://app.example/admin/", routerBase("", "https://app.example/admin/users", rootBundle, []string{"users", "administrators"}),
		"a route that only begins with the folder's letters does not name it")
	var rootApp spaRoutes
	require.Equal(t, []string{"https://app.example/admin/settings"},
		inputsOf(rootApp.actions(false, nil, []string{"admin/settings"}, "https://app.example/admin/users",
			routerBase("", "https://app.example/admin/users", rootBundle, []string{"admin/settings"}))))
}

func inputsOf(actions []*types.Action) (got []string) {
	for _, action := range actions {
		got = append(got, action.Input)
	}
	return got
}

func TestSPARoutesActions(t *testing.T) {
	inputs := func(actions []*types.Action) (got []string) {
		for _, action := range actions {
			got = append(got, action.Input)
		}
		return got
	}

	var routes spaRoutes
	require.Equal(t, []string{"https://app.example/#/settings", "https://app.example/#/admin/users"},
		inputs(routes.actions(false, nil, []string{"settings", "logout", "admin/users", "account/sign-out"}, "https://app.example/#/home", "https://app.example/")),
		"hash routes go after #/, and logout routes are skipped")
	require.Empty(t, routes.actions(false, nil, []string{"settings"}, "https://app.example/#/", "https://app.example/"), "a target already queued is not queued again")

	require.Equal(t, []string{"https://app.example/one/settings", "https://app.example/two/settings"},
		append(inputs(routes.actions(false, nil, []string{"settings"}, "https://app.example/one/", "https://app.example/one/")),
			inputs(routes.actions(false, nil, []string{"settings"}, "https://app.example/two/x", "https://app.example/two/"))...),
		"one route name in two apps is two pages, resolved against each document base")

	var guarded spaRoutes
	require.Equal(t, []string{"https://app.example/#/account"},
		inputs(guarded.actions(false, nil, []string{"account", "account/delete", "logout"}, "https://app.example/#/", "https://app.example/")),
		"a destructive route is refused like a destructive link")
	var allowed spaRoutes
	require.Equal(t, []string{"https://app.example/#/account", "https://app.example/#/account/delete"},
		inputs(allowed.actions(true, nil, []string{"account", "account/delete", "logout"}, "https://app.example/#/", "https://app.example/")),
		"-allow-destructive-actions loads it, and logout stays skipped")
	var underBase spaRoutes
	require.Empty(t, underBase.actions(false, nil, []string{"confirm"}, "https://app.example/account/delete/", "https://app.example/account/delete/"),
		"a route under a destructive base is refused")

	var scoped spaRoutes
	outOfScope := func(u string) bool { return !strings.Contains(u, "admin") }
	require.Equal(t, []string{"https://app.example/#/settings"},
		inputs(scoped.actions(false, outOfScope, []string{"settings", "admin/users"}, "https://app.example/#/", "https://app.example/")),
		"a hash route the scope excludes is not loaded")
	require.Equal(t, []string{"https://app.example/settings"},
		inputs(scoped.actions(false, outOfScope, []string{"settings", "admin"}, "https://app.example/", "https://app.example/")),
		"neither is a history route")

	var nonHTTP spaRoutes
	allowAll := func(string) bool { return true }
	require.Empty(t, nonHTTP.actions(false, allowAll, []string{"passwd"}, "https://app.example/", "file:///etc/"),
		"file base URI is refused")
	require.Empty(t, nonHTTP.actions(false, allowAll, []string{"passwd"}, "https://app.example/", "file://app.example/etc/"),
		"host-bearing file base URI is refused")
	require.Empty(t, nonHTTP.actions(false, allowAll, []string{"x"}, "https://app.example/", "javascript:alert(1)"),
		"javascript base URI is refused")
	require.Empty(t, nonHTTP.actions(false, allowAll, []string{"settings"}, "file:///index.html#/", "file:///"),
		"non-http hash page URL is refused")
}
