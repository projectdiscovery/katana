package crawler

import (
	"testing"

	"github.com/happyhackingspace/dit"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/stretchr/testify/require"
)

func TestCrawlerOptionsPropagation(t *testing.T) {
	c, err := New(Options{
		UseInstalledChrome: true,
		ChromiumPath:       "/mock/chrome",
		MaxBrowsers:        1,
	})
	require.NoError(t, err)
	require.True(t, c.options.UseInstalledChrome)
	require.Equal(t, "/mock/chrome", c.options.ChromiumPath)
	require.Nil(t, c.explosionBudget, "zero ExplosionBudget leaves explosion budget off")

	withBudget, err := New(Options{
		UseInstalledChrome: true,
		ChromiumPath:       "/mock/chrome",
		MaxBrowsers:        1,
		ExplosionBudget:    2,
	})
	require.NoError(t, err)
	require.NotNil(t, withBudget.explosionBudget)
}

func TestNavigationKey(t *testing.T) {
	link := func(href string) *types.Action {
		return &types.Action{Element: &types.HTMLElement{
			TagName:    "A",
			Attributes: map[string]string{"href": "next"},
			Href:       href,
		}}
	}
	first := link("https://x/one/next")
	require.NotEqual(t, navigationKey(first), navigationKey(link("https://x/two/next")))
	require.Equal(t, navigationKey(first), navigationKey(link("https://x/one/next")))

	load := &types.Action{Type: types.ActionTypeLoadURL, Input: "https://x/one/next"}
	require.Equal(t, load.Hash(), navigationKey(load))
}

func TestResolveHTTPLink(t *testing.T) {
	const page = "http://example.com/a/index.html"
	tests := []struct {
		href string
		want string
		ok   bool
	}{
		{href: "/hidden/alpha", want: "http://example.com/hidden/alpha", ok: true},
		{href: "beta", want: "http://example.com/a/beta", ok: true},
		{href: "https://other.com/x", want: "https://other.com/x", ok: true},
		{href: "javascript:void(0)"},
		{href: "mailto:a@example.com"},
		{href: ""},
	}
	for _, tt := range tests {
		got, ok := resolveHTTPLink(tt.href, page)
		require.Equal(t, tt.ok, ok, tt.href)
		require.Equal(t, tt.want, got, tt.href)
	}
}

func TestSimilarLinkFollowed(t *testing.T) {
	const page = "http://example.com/"
	link := func(href string) *types.Action {
		return &types.Action{Element: &types.HTMLElement{TagName: "A", Attributes: map[string]string{"href": href}}}
	}
	trie := utils.NewPathTrie(0)
	c := &Crawler{
		options:      Options{URLFingerprint: func(u string) string { return utils.FingerprintURL(u, trie) }},
		similarLinks: map[string]struct{}{},
	}
	require.False(t, c.similarLinkFollowed(link("/p/1"), page))
	require.True(t, c.similarLinkFollowed(link("/p/2"), page), "same pattern as /p/1")
	require.False(t, c.similarLinkFollowed(link("/about"), page))
	require.False(t, c.similarLinkFollowed(&types.Action{Type: types.ActionTypeLoadURL, Input: "http://example.com/p/3"}, page), "only links are filtered")

	off := &Crawler{similarLinks: map[string]struct{}{}}
	require.False(t, off.similarLinkFollowed(link("/p/1"), page))
	require.False(t, off.similarLinkFollowed(link("/p/2"), page), "-fsu off follows every link")
}

func TestMarkSimilarURL_Seed(t *testing.T) {
	trie := utils.NewPathTrie(0)
	c := &Crawler{
		options:      Options{URLFingerprint: func(u string) string { return utils.FingerprintURL(u, trie) }},
		similarLinks: map[string]struct{}{},
	}
	require.True(t, c.markSimilarURL("http://example.com/p/1"), "seed is new")
	link := &types.Action{Element: &types.HTMLElement{TagName: "A", Attributes: map[string]string{"href": "/p/2"}}}
	require.True(t, c.similarLinkFollowed(link, "http://example.com/"), "link similar to the seed is skipped")
}

func TestLinkBase_BaseHref(t *testing.T) {
	const pageURL = "http://example.com/"
	require.Equal(t, pageURL, baseOrPage("", pageURL))
	base := baseOrPage("http://example.com/docs/", pageURL)
	require.Equal(t, "http://example.com/docs/", base)

	trie := utils.NewPathTrie(0)
	c := &Crawler{
		options:      Options{URLFingerprint: func(u string) string { return utils.FingerprintURL(u, trie) }},
		similarLinks: map[string]struct{}{},
	}
	link := func(href string) *types.Action {
		return &types.Action{Element: &types.HTMLElement{TagName: "A", Attributes: map[string]string{"href": href}}}
	}
	// "guide" resolves to /docs/guide under the base, so it is not similar to /guide.
	require.False(t, c.similarLinkFollowed(link("/guide"), pageURL))
	require.False(t, c.similarLinkFollowed(link("guide"), base))
	require.True(t, c.similarLinkFollowed(link("guide"), base), "same resolved URL")
}

func TestLinkBase_FilterOffSkipsEval(t *testing.T) {
	c := &Crawler{}
	// A nil page would panic if linkBase evaluated in the browser.
	require.Equal(t, "http://example.com/a", c.linkBase(nil, "http://example.com/a"))
}

func TestActionTarget(t *testing.T) {
	c := &Crawler{options: Options{AutomaticFormFill: true}}
	require.Equal(t, "https://app.example/a", c.actionTarget(&types.Action{Type: types.ActionTypeLoadURL, Input: "https://app.example/a"}))
	require.Equal(t, "https://app.example/b", c.actionTarget(&types.Action{Type: types.ActionTypeLeftClick, Element: &types.HTMLElement{Href: "https://app.example/b"}}))
	require.Equal(t, "https://app.example/b", c.actionTarget(&types.Action{Type: types.ActionTypeLeftClickDown, Element: &types.HTMLElement{Href: "https://app.example/b"}}), "a left click down recovers to its target")
	require.Empty(t, c.actionTarget(&types.Action{Type: types.ActionTypeLeftClick, Element: &types.HTMLElement{Href: "javascript:void(0)"}}), "a click that names no page has no target")
	require.Empty(t, c.actionTarget(&types.Action{Type: types.ActionTypeLeftClick, Element: &types.HTMLElement{TagName: "button"}}))
	form := &types.HTMLForm{
		Action: "https://app.example/form",
		Elements: []*types.HTMLElement{
			{TagName: "BUTTON", Type: "submit", XPath: "//button", Attributes: map[string]string{"formaction": "https://app.example/next"}},
		},
	}
	require.Equal(t, "https://app.example/next", c.actionTarget(&types.Action{Type: types.ActionTypeFillForm, Form: form}), "a fill form recovers to its submit target")
}

func TestOriginOfURL(t *testing.T) {
	require.Equal(t, "https://app.example.com", originOfURL("https://app.example.com/a?b=1#c"))
	require.Equal(t, "http://127.0.0.1:8080", originOfURL("http://127.0.0.1:8080/x"))
	require.Equal(t, "http://[::1]:8080", originOfURL("http://[::1]:8080/x"))
	require.Empty(t, originOfURL("/relative"))
	require.Empty(t, originOfURL(""))
}

func TestCanSignInStaysOnLoginHostUntilRejected(t *testing.T) {
	c := &Crawler{loggedIn: true, loginHost: "https://app.example.com"}
	require.True(t, c.canSignIn("https://app.example.com/login"))
	require.True(t, c.canSignIn("https://APP.example.com:443/login"), "the default port is the same origin")
	require.False(t, c.canSignIn("http://app.example.com/login"), "plain HTTP does not get the credentials")
	require.False(t, c.canSignIn("https://app.example.com:8443/login"), "another port does not get the credentials")
	require.False(t, c.canSignIn("https://community.example.com/login"), "another in-scope host does not get the credentials")

	c.loginRejected = true
	require.False(t, c.canSignIn("https://app.example.com/login"), "rejected credentials are not sent again")
}

func TestLoginFormForMatchesFieldsAcrossTemplateForms(t *testing.T) {
	templateForm := &types.HTMLForm{
		ID: "template-login",
		Elements: []*types.HTMLElement{
			{TagName: "INPUT", Attributes: map[string]string{"name": "tpl_email"}},
			{TagName: "INPUT", Attributes: map[string]string{"name": "tpl_password"}},
		},
	}
	loginForm := &types.HTMLForm{
		ID: "login",
		Elements: []*types.HTMLElement{
			{TagName: "INPUT", Attributes: map[string]string{"name": "email"}},
			{TagName: "INPUT", Attributes: map[string]string{"name": "password"}},
		},
	}
	forms := []*types.HTMLForm{templateForm, loginForm}

	login := dit.FormResult{Type: "login", Fields: map[string]string{"email": "username", "password": "password"}}
	require.Same(t, loginForm, loginFormFor(login, forms), "the browser form is matched by field names, not index")

	missing := dit.FormResult{Type: "login", Fields: map[string]string{"other": "username"}}
	require.Nil(t, loginFormFor(missing, forms), "a form whose fields are absent is not matched")
}

func TestSameLoginFormDistinguishesAnotherPasswordForm(t *testing.T) {
	login := &types.HTMLForm{
		Method:     "post",
		Attributes: map[string]string{"action": "/login"},
		Elements: []*types.HTMLElement{
			{TagName: "INPUT", Attributes: map[string]string{"name": "email"}},
			{TagName: "INPUT", Attributes: map[string]string{"name": "password"}},
		},
	}
	rejected := &types.HTMLForm{
		Method:     "post",
		Attributes: map[string]string{"action": "/login", "class": "has-error"},
		Elements: []*types.HTMLElement{
			{TagName: "INPUT", Attributes: map[string]string{"name": "email"}},
			{TagName: "INPUT", Attributes: map[string]string{"name": "password"}},
		},
	}
	changePassword := &types.HTMLForm{
		Method:     "post",
		Attributes: map[string]string{"action": "/account/password"},
		Elements: []*types.HTMLElement{
			{TagName: "INPUT", Attributes: map[string]string{"name": "new_password"}},
			{TagName: "INPUT", Attributes: map[string]string{"name": "confirm_password"}},
		},
	}
	sameWithoutAction := &types.HTMLForm{
		Method: "post",
		Elements: []*types.HTMLElement{
			{TagName: "INPUT", Attributes: map[string]string{"name": "email"}},
			{TagName: "INPUT", Attributes: map[string]string{"name": "password"}},
		},
	}
	sameAfterRedirect := &types.HTMLForm{
		Method: "post",
		Action: "https://app.example.com/login?error=1",
		Elements: []*types.HTMLElement{
			{TagName: "INPUT", Attributes: map[string]string{"name": "email"}},
			{TagName: "INPUT", Attributes: map[string]string{"name": "password"}},
		},
	}
	require.True(t, sameLoginForm(rejected, login), "a rejected login form stays the same login form")
	require.True(t, sameLoginForm(sameAfterRedirect, sameWithoutAction), "a response URL change does not hide a rejected login form")
	require.False(t, sameLoginForm(changePassword, login), "a landing change-password form is not the login form")
}

func TestLoginSubmitAllowedStaysOnLoginOrigin(t *testing.T) {
	form := func(action, formaction string) *types.HTMLForm {
		return &types.HTMLForm{
			Action: action,
			Elements: []*types.HTMLElement{
				{TagName: "BUTTON", Type: "submit", XPath: "//button", Attributes: map[string]string{"formaction": formaction}},
			},
		}
	}
	host := "https://app.example.com"
	pageURL := "https://app.example.com/login"
	require.True(t, loginSubmitAllowed(form("https://community.example.com/login", ""), pageURL, false, host), "the first sign-in is unchanged")
	require.True(t, loginSubmitAllowed(form("/login", ""), pageURL, true, host))
	require.True(t, loginSubmitAllowed(form("https://APP.example.com:443/login", ""), pageURL, true, host))
	require.False(t, loginSubmitAllowed(form("https://community.example.com/login", ""), pageURL, true, host))
	require.False(t, loginSubmitAllowed(form("https://app.example.com/login", "https://community.example.com/login"), pageURL, true, host), "a cross-origin formaction is kept off the credentials")
}

func TestLoginSubmitControlPrefersExplicitSubmit(t *testing.T) {
	toggle := &types.HTMLElement{TagName: "BUTTON", Type: "submit", XPath: "//form/button[1]", Attributes: map[string]string{"id": "toggle"}}
	explicit := &types.HTMLElement{TagName: "BUTTON", Type: "submit", XPath: "//form/button[2]", Attributes: map[string]string{"type": "submit"}}
	form := &types.HTMLForm{Action: "https://app.example.com/login", Elements: []*types.HTMLElement{toggle, explicit}}
	require.Same(t, explicit, loginSubmitControl(form), "the login form prefers the explicit submit control")
	require.Same(t, toggle, firstSubmitControl(form), "ordinary form fill keeps the first submit control")

	fallback := &types.HTMLForm{Action: "https://app.example.com/login", Elements: []*types.HTMLElement{toggle}}
	require.Same(t, toggle, loginSubmitControl(fallback), "a login form without an explicit submit falls back to the first submit control")
}

func TestLoginSubmitAllowedUsesExplicitSubmitTarget(t *testing.T) {
	form := &types.HTMLForm{
		Action: "https://app.example.com/login",
		Elements: []*types.HTMLElement{
			{TagName: "BUTTON", Type: "submit", XPath: "//form/button[1]", Attributes: map[string]string{"id": "toggle"}},
			{TagName: "BUTTON", Type: "submit", XPath: "//form/button[2]", Attributes: map[string]string{"type": "submit", "formaction": "https://community.example.com/login"}},
		},
	}
	require.False(t, loginSubmitAllowed(form, "https://app.example.com/login", true, "https://app.example.com"),
		"the explicit submit control's formaction decides whether the credentials may be sent")
}

func TestPostLoginOriginUsesCurrentPage(t *testing.T) {
	require.Equal(t, "https://app.example.com", postLoginOrigin("https://app.example.com/home", "https://sso.example.com/login"))
	require.Equal(t, "https://sso.example.com", postLoginOrigin("", "https://sso.example.com/login"))
}
