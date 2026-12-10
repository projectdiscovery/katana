package files

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

const openIDConfiguration = `{
	"issuer": "https://login.example.test",
	"authorization_endpoint": "https://login.example.test/oauth2/authorize",
	"token_endpoint": "https://login.example.test/oauth2/token",
	"jwks_uri": "https://login.example.test/.well-known/jwks.json",
	"scopes_supported": ["openid", "profile"],
	"mtls_endpoint_aliases": {"token_endpoint": "https://mtls.example.test/oauth2/token"}
}`

const assetLinks = `[{
	"relation": ["delegate_permission/common.handle_all_urls"],
	"target": {"namespace": "web", "site": "https://www.example.test"}
}, {
	"relation": ["delegate_permission/common.handle_all_urls"],
	"target": {"namespace": "android_app", "package_name": "test.example.app", "sha256_cert_fingerprints": ["AB:CD"]}
}]`

const appSiteAssociation = `{
	"applinks": {
		"apps": [],
		"details": [
			{"appID": "TEAM.test.example.app", "paths": ["/orders/*", "NOT /orders/internal/*", "/help"]},
			{"appIDs": ["TEAM.test.example.app"], "components": [
				{"/": "/account/settings"},
				{"/": "/promo/?/details"},
				{"/": "/admin/*", "exclude": true}
			]}
		]
	},
	"webcredentials": {"apps": ["TEAM.test.example.app"]}
}`

func TestWellKnownEndpoints(t *testing.T) {
	require.Equal(t, []string{
		"https://login.example.test/oauth2/authorize",
		"https://login.example.test",
		"https://login.example.test/.well-known/jwks.json",
		"https://mtls.example.test/oauth2/token",
		"https://login.example.test/oauth2/token",
	}, wellKnownEndpoints("openid-configuration", []byte(openIDConfiguration)))

	require.Equal(t, []string{"https://www.example.test"}, wellKnownEndpoints("assetlinks.json", []byte(assetLinks)))

	require.Equal(t, []string{"/orders/", "/help", "/account/settings", "/promo/"}, wellKnownEndpoints(appleAppSiteAssociation, []byte(appSiteAssociation)))

	require.Nil(t, wellKnownEndpoints("openid-configuration", []byte("<html>not found</html>")))
}

func TestAppLinkPathsFirstFormat(t *testing.T) {
	doc := map[string]any{"applinks": map[string]any{"details": map[string]any{
		"TEAM.test.example.app": map[string]any{"paths": []any{"/videos/*", "*"}},
	}}}
	require.Equal(t, []string{"/videos/"}, appLinkPaths(doc))
}

func TestWellKnownCrawlerVisit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/apple-app-site-association":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(appSiteAssociation))
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"userinfo_endpoint": "` + "http://" + r.Host + `/oauth/userinfo"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	crawler := &wellKnownCrawler{httpclient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)}
	navigationRequests, err := crawler.Visit(context.Background(), server.URL+"/app/?a=1")
	require.NoError(t, err)

	var got []string
	for _, req := range navigationRequests {
		got = append(got, req.URL)
		require.Equal(t, "file", req.Tag)
		require.Equal(t, "wellknown", req.Attribute)
	}
	require.Equal(t, []string{
		server.URL + "/oauth/userinfo",
		server.URL + "/orders/",
		server.URL + "/help",
		server.URL + "/account/settings",
		server.URL + "/promo/",
	}, got)
}

func TestKnownFilesAllReadsWellKnownWithoutSitemap(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			_, _ = w.Write([]byte(`{"token_endpoint": "` + "http://" + r.Host + `/token"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	knownFiles := New(retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), "all")
	navigationRequests, _ := knownFiles.RequestWithContext(context.Background(), server.URL)

	var got []string
	for _, req := range navigationRequests {
		got = append(got, req.URL)
	}
	require.Equal(t, []string{server.URL + "/token"}, got)
}
