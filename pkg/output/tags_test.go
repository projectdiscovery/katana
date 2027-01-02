package output

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

func TestClassifyEndpointTags_FunctionalSignals(t *testing.T) {
	docFromHTML := func(t *testing.T, body string) *goquery.Document {
		t.Helper()
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
		require.NoError(t, err)
		return doc
	}

	tests := []struct {
		name   string
		result *Result
		want   []string
	}{
		{
			name: "login path with php extension",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/auth/login.php"},
			},
			want: []string{TagLogin},
		},
		{
			name: "login form via goquery reader",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/portal"},
				Response: &navigation.Response{
					Reader: docFromHTML(t, `<form method="post" action="/session"><input name="user"><input type="password" name="pass"></form>`),
				},
			},
			want: []string{TagLogin},
		},
		{
			name: "login form via HTML body fallback without reader",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/portal"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html; charset=utf-8"},
					Body:    `<html><body><form method="POST"><input type="text" name="email"><input type="PASSWORD" name="pwd"></form></body></html>`,
				},
			},
			want: []string{TagLogin},
		},
		{
			name: "register path with self-posting password form does not add login",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/register"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<form method="post"><input name="email"><input type="password" name="pw"></form>`,
				},
			},
			want: []string{TagRegister},
		},
		{
			name: "register path with hash self-posting password form does not add login",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/register"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<form method="post" action="#"><input name="email"><input type="password" name="pw"></form>`,
				},
			},
			want: []string{TagRegister},
		},
		{
			name: "register path with same-destination action URL does not add login (reader)",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/register"},
				Response: &navigation.Response{
					Reader: docFromHTML(t, `<form method="post" action="/register#form"><input type="password" name="pw"></form>`),
				},
			},
			want: []string{TagRegister},
		},
		{
			name: "register page with separate session login form keeps login tag",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/register"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<form method="post" action="/session"><input type="password" name="pw"></form>`,
				},
			},
			want: []string{TagLogin, TagRegister},
		},
		{
			name: "portal with register form before self-posting login form keeps login regardless of order",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/portal"},
				Response: &navigation.Response{
					Forms:   []navigation.Form{{Method: "POST", Action: "/register"}},
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<form method="post" action="/register"><input name="email"></form><form method="post"><input type="password" name="pw"></form>`,
				},
			},
			want: []string{TagLogin, TagRegister},
		},
		{
			name: "portal with two-segment password reset form action tags password-reset not login",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/portal"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<form method="post" action="/account/password/reset"><input type="password" name="pw"></form>`,
				},
			},
			want: []string{TagPasswordReset},
		},
		{
			name: "effective HTTP request headers from resp.Request override navigation.Request.Headers",
			result: &Result{
				Request: &navigation.Request{Method: "POST", URL: "https://example.com/service"},
				Response: &navigation.Response{
					Resp: &http.Response{
						StatusCode: 200,
						Request: &http.Request{
							Method: "POST",
							Header: http.Header{"Soapaction": []string{"GetUser"}},
						},
					},
					Headers: navigation.Headers{"Content-Type": "text/plain"},
				},
			},
			want: []string{TagAPI},
		},
		{
			name: "password reset two-segment path",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/account/password/reset"},
			},
			want: []string{TagPasswordReset},
		},
		{
			name: "oauth well-known and query params",
			result: &Result{
				Request: &navigation.Request{
					Method: "GET",
					URL:    "https://auth.example.com/oauth2/authorize?client_id=web123&response_type=code&redirect_uri=https://app.example.com/cb",
				},
			},
			want: []string{TagOAuth, TagRedirectCandidate},
		},
		{
			name: "upload via multipart request header",
			result: &Result{
				Request: &navigation.Request{
					Method:  "POST",
					URL:     "https://example.com/api/v1/avatar",
					Headers: map[string]string{"Content-Type": "multipart/form-data; boundary=----abc"},
				},
			},
			want: []string{TagAPI, TagUpload},
		},
		{
			name: "upload via HTML file input",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/profile/settings"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<form method="post" enctype="multipart/form-data"><input type="file" name="avatar"></form>`,
				},
			},
			want: []string{TagUpload},
		},
		{
			name: "upload via extracted Response.Forms",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/import"},
				Response: &navigation.Response{
					Forms: []navigation.Form{{Method: "POST", Action: "/files/upload", Enctype: "multipart/form-data"}},
				},
			},
			want: []string{TagUpload},
		},
		{
			name: "graphql by path",
			result: &Result{
				Request: &navigation.Request{Method: "POST", URL: "https://example.com/api/graphql"},
			},
			want: []string{TagAPI, TagGraphQL},
		},
		{
			name: "graphql by POST JSON body on custom path",
			result: &Result{
				Request: &navigation.Request{
					Method:  "POST",
					URL:     "https://example.com/query-endpoint",
					Headers: map[string]string{"Content-Type": "application/json"},
					Body:    `{"query":"query Viewer { viewer { id } }"}`,
				},
			},
			want: []string{TagAPI, TagGraphQL},
		},
		{
			name: "graphql via knowledgebase endpoints extractor",
			result: &Result{
				Request: &navigation.Request{Method: "POST", URL: "https://example.com/custom-rpc"},
				Response: &navigation.Response{
					KnowledgeBase: map[string]any{
						"endpoints": map[string]any{"class": "graphql"},
					},
				},
			},
			want: []string{TagAPI, TagGraphQL},
		},
		{
			name: "idor candidate via numeric path ID",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/api/v1/users/42"},
			},
			want: []string{TagAPI, TagIDORCandidate},
		},
		{
			name: "idor candidate via UUID path ID",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/orders/550e8400-e29b-41d4-a716-446655440000"},
			},
			want: []string{TagIDORCandidate},
		},
		{
			name: "idor candidate via Mongo ObjectId and download",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/documents/507f1f77bcf86cd799439011/download"},
			},
			want: []string{TagDownload, TagIDORCandidate},
		},
		{
			name: "idor candidate via prefixed resource ID",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/accounts/acct_9f8a7b6c"},
			},
			want: []string{TagIDORCandidate},
		},
		{
			name: "idor candidate via query parameter and attachment header",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/files?file_id=99"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Disposition": `attachment; filename="report.pdf"`},
				},
			},
			want: []string{TagDownload, TagIDORCandidate},
		},
		{
			name: "idor candidate via camelCase query parameter",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/profile?userId=101"},
			},
			want: []string{TagIDORCandidate},
		},
		{
			name: "idor candidate via uppercase ID query parameter suffix",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/product?productID=5"},
			},
			want: []string{TagIDORCandidate},
		},
		{
			name: "idor candidate via object ID with json extension",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/api/v1/users/42.json"},
			},
			want: []string{TagAPI, TagIDORCandidate},
		},
		{
			name: "idor candidate via object ID with pdf extension",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/invoices/1001.pdf"},
			},
			want: []string{TagIDORCandidate, TagPayment},
		},
		{
			name: "idor candidate via object ID with php extension",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/orders/42.php"},
			},
			want: []string{TagIDORCandidate},
		},
		{
			name: "idor candidate with snake_case resource parent segment",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/api/user_accounts/42"},
			},
			want: []string{TagAPI, TagIDORCandidate},
		},
		{
			name: "api namespace xml endpoint stays api",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/api/v1/items.xml"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "application/xml"},
				},
			},
			want: []string{TagAPI},
		},
		{
			name: "static asset under downloads directory keeps download tag only",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/downloads/report.png"},
			},
			want: []string{TagDownload},
		},
		{
			name: "redirect from register to login page keeps self-posting login tag",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/register"},
				Response: &navigation.Response{
					Resp: &http.Response{
						StatusCode: 200,
						Request:    &http.Request{URL: &url.URL{Scheme: "https", Host: "example.com", Path: "/signin"}},
					},
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<form method="post"><input type="password" name="pw"></form>`,
				},
			},
			want: []string{TagLogin, TagRegister},
		},
		{
			name: "register page with base href resolves relative session form to auth and keeps login (body)",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/register/index.html"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<html><head><base href="/auth/"></head><body><form action="session"><input type="password" name="pw"></form></body></html>`,
				},
			},
			want: []string{TagLogin, TagRegister},
		},
		{
			name: "register page with base href resolves relative session form to auth and keeps login (reader)",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/register/index.html"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Reader:  docFromHTML(t, `<html><head><base href="/auth/"></head><body><form action="session"><input type="password" name="pw"></form></body></html>`),
				},
			},
			want: []string{TagLogin, TagRegister},
		},
		{
			name: "template-contained base element is ignored and does not suppress login (body)",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/portal"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<html><head><template><base href="/register/"></template></head><body><form action="session"><input type="password" name="pw"></form></body></html>`,
				},
			},
			want: []string{TagLogin},
		},
		{
			name: "template-contained base element is ignored and does not suppress login (reader)",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/portal"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Reader:  docFromHTML(t, `<html><head><template><base href="/register/"></template></head><body><form action="session"><input type="password" name="pw"></form></body></html>`),
				},
			},
			want: []string{TagLogin},
		},
		{
			name: "GET query.json with GraphQL response and kb-endpoints keeps api and graphql",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/query.json"},
				Response: &navigation.Response{
					Headers:       navigation.Headers{"Content-Type": "application/graphql-response+json"},
					KnowledgeBase: map[string]any{"endpoints": map[string]any{"class": "graphql"}},
				},
			},
			want: []string{TagAPI, TagGraphQL},
		},
		{
			name: "explicit application/graphql content-type still tags even with static-looking suffix",
			result: &Result{
				Request: &navigation.Request{
					Method:  "POST",
					URL:     "https://example.com/endpoint.js",
					Headers: map[string]string{"Content-Type": "application/graphql"},
				},
			},
			want: []string{TagAPI, TagGraphQL},
		},
		{
			name: "ssrf candidate via url query param with remote URL",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/render?url=https://cdn.example.com/page"},
			},
			want: []string{TagSSRFCandidate},
		},
		{
			name: "ssrf candidate via explicit webhook_url param",
			result: &Result{
				Request: &navigation.Request{Method: "POST", URL: "https://example.com/webhooks/test?webhook_url=foo"},
			},
			want: []string{TagSSRFCandidate, TagWebhook},
		},
		{
			name: "redirect candidate via weak param with relative path",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/go?next=/dashboard"},
			},
			want: []string{TagRedirectCandidate},
		},
		{
			name: "admin payment and debug endpoints",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/admin/invoices/15"},
			},
			want: []string{TagAdmin, TagIDORCandidate, TagPayment},
		},
		{
			name: "debug actuator and swagger",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/actuator/heapdump"},
			},
			want: []string{TagDebug},
		},
		{
			name: "SOAP service endpoint",
			result: &Result{
				Request: &navigation.Request{
					Method:  "POST",
					URL:     "https://example.com/Services/Orders.asmx",
					Headers: map[string]string{"SOAPAction": "GetOrder"},
				},
			},
			want: []string{TagAPI},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyEndpointTags(tc.result)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestClassifyEndpointTags_FalsePositiveGuards(t *testing.T) {
	tests := []struct {
		name   string
		result *Result
		want   []string
	}{
		{
			name:   "nil result",
			result: nil,
			want:   nil,
		},
		{
			name: "blog slug containing login word is not login",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/blog/how-to-build-a-login-page"},
			},
			want: nil,
		},
		{
			name: "date archive path is not idor-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/2026/12/25/holiday-post"},
			},
			want: nil,
		},
		{
			name: "posts year-month date path requires date guard",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/posts/2026/12"},
			},
			want: nil,
		},
		{
			name: "blog year-month archive is not idor-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/blog/2026/05/release"},
			},
			want: nil,
		},
		{
			name: "static asset with numeric filename is not idor-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/static/12345.js"},
			},
			want: nil,
		},
		{
			name: "static asset under resource/id path requires static asset guard",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/users/42/avatar.png"},
			},
			want: nil,
		},
		{
			name: "static js under admin directory is not tagged admin",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/admin/static/app.js"},
			},
			want: nil,
		},
		{
			name: "static js under swagger-ui directory is not tagged debug or api",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/swagger-ui/swagger-ui-bundle.js"},
			},
			want: nil,
		},
		{
			name: "static js under wp-content uploads is not tagged upload",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/wp-content/uploads/2026/05/player.js"},
			},
			want: nil,
		},
		{
			name: "static js under graphql path with kb-endpoints path-derived class is not tagged graphql or api",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/graphql/client.js"},
				Response: &navigation.Response{
					Headers:       navigation.Headers{"Content-Type": "text/javascript"},
					KnowledgeBase: map[string]any{"endpoints": map[string]any{"class": "graphql"}},
				},
			},
			want: nil,
		},
		{
			name: "unusable javascript base href falls back to docURL and preserves self-posting register guard",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/register"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<html><head><base href="javascript:alert(1)"></head><body><form action="#"><input type="password" name="pw"></form></body></html>`,
				},
			},
			want: []string{TagRegister},
		},
		{
			name: "ordinary snake_case word user_settings is not idor-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/account/user_settings"},
			},
			want: nil,
		},
		{
			name: "version number 1.2 is not stripped to numeric idor-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/releases/1.2"},
			},
			want: nil,
		},
		{
			name: "excluded uppercase ID param clientID is not idor-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/home?clientID=5&VALID=1"},
			},
			want: nil,
		},
		{
			name: "static sitemap.xml with application/xml is not api",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/sitemap.xml"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "application/xml"},
				},
			},
			want: nil,
		},
		{
			name: "static manifest.json with kb-endpoints xhr class is not api",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/manifest.json"},
				Response: &navigation.Response{
					Headers:       navigation.Headers{"Content-Type": "application/json"},
					KnowledgeBase: map[string]any{"endpoints": map[string]any{"class": "xhr"}},
				},
			},
			want: nil,
		},
		{
			name: "urlencoded HTML contact form with kb-endpoints rest class is not api",
			result: &Result{
				Request: &navigation.Request{
					Method:  "POST",
					URL:     "https://example.com/contact",
					Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
				},
				Response: &navigation.Response{
					Headers:       navigation.Headers{"Content-Type": "text/html"},
					KnowledgeBase: map[string]any{"endpoints": map[string]any{"class": "rest"}},
				},
			},
			want: nil,
		},
		{
			name: "javascript response containing HTML form string via Reader is not tagged login or upload",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/assets/app.js"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "application/javascript"},
					Reader:  mustGoqueryDoc(t, `var t='<form action="/session"><input type="password"><input type="file"></form>';`),
					Body:    `var t='<form action="/session"><input type="password"><input type="file"></form>';`,
				},
			},
			want: nil,
		},
		{
			name: "redirect from portal to register suppresses self-posting login tag",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/portal"},
				Response: &navigation.Response{
					Resp: &http.Response{
						StatusCode: 200,
						Request:    &http.Request{URL: &url.URL{Scheme: "https", Host: "example.com", Path: "/register"}},
					},
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<form method="post"><input type="password" name="pw"></form>`,
				},
			},
			want: nil,
		},
		{
			name: "pagination query params are not idor-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/api/v1/items?page=2&limit=20"},
			},
			want: []string{TagAPI},
		},
		{
			name: "numeric pagination next param is not redirect-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/articles?next=2"},
			},
			want: nil,
		},
		{
			name: "non-URL value in generic url param is not ssrf-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/docs?url=getting-started"},
			},
			want: nil,
		},
		{
			name: "static manifest.json GET is not api",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/manifest.json"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "application/json"},
				},
			},
			want: nil,
		},
		{
			name: "password-change form with two password inputs is not login",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/settings/security"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<form method="post"><input type="password" name="current"><input type="password" name="new"></form>`,
				},
			},
			want: nil,
		},
		{
			name: "HTML comment containing password input is not login",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/about"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Body:    `<html><!-- <form><input type="password"></form> --><body>Hello</body></html>`,
				},
			},
			want: nil,
		},
		{
			name: "401 API endpoint is not tagged login",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/api/v1/profile"},
				Response: &navigation.Response{
					StatusCode: http.StatusUnauthorized,
					Headers:    navigation.Headers{"WWW-Authenticate": "Bearer", "Content-Type": "application/json"},
				},
			},
			want: []string{TagAPI},
		},
		{
			name: "analytics and tracing *_id params are not idor-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/home?trace_id=abc123&ga_id=999&client_id=web"},
			},
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyEndpointTags(tc.result)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestStandardWriter_TagEndpointsJSONAndOmitBody(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "out.jsonl")

	w, err := New(Options{
		JSON:               true,
		TagEndpoints:       true,
		OmitBody:           true,
		OutputFile:         outPath,
		FieldConfig:        writeFieldConfig(t),
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	res := &Result{
		Request: &navigation.Request{Method: "GET", URL: "https://example.com/portal"},
		Response: &navigation.Response{
			StatusCode: 200,
			Resp:       &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"text/html"}}},
			Headers:    navigation.Headers{"Content-Type": "text/html"},
			Body:       `<form method="post"><input type="password" name="pw"><input type="file" name="doc"></form>`,
		},
	}
	require.NoError(t, w.Write(res))
	require.NoError(t, w.Close())

	// Caller result also receives computed tags for OnResult consumers.
	require.Equal(t, []string{TagLogin, TagUpload}, res.Tags)

	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, []any{TagLogin, TagUpload}, decoded["tags"])

	// Body was omitted in output even though it was inspected for tagging.
	respObj, ok := decoded["response"].(map[string]any)
	require.True(t, ok)
	_, hasBody := respObj["body"]
	require.False(t, hasBody)
}

func TestStandardWriter_TagEndpointsOffByDefault(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "out.jsonl")

	w, err := New(Options{
		JSON:               true,
		OutputFile:         outPath,
		FieldConfig:        writeFieldConfig(t),
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	res := &Result{
		Request: &navigation.Request{Method: "GET", URL: "https://example.com/login"},
	}
	require.NoError(t, w.Write(res))
	require.NoError(t, w.Close())

	require.Nil(t, res.Tags)
	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.NotContains(t, string(raw), `"tags"`)
}

func TestStandardWriter_MatchAndFilterTags(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "matched.txt")

	// MatchTags auto-enables endpoint tagging and keeps default screen output as plain URLs.
	w, err := New(Options{
		MatchTags:          []string{"IDOR-CANDIDATE", "graphql"},
		FilterTags:         []string{"admin"},
		OutputFile:         outPath,
		FieldConfig:        writeFieldConfig(t),
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	require.NoError(t, w.Write(&Result{Request: &navigation.Request{Method: "GET", URL: "https://example.com/api/v1/users/42"}}))
	require.NoError(t, w.Write(&Result{Request: &navigation.Request{Method: "POST", URL: "https://example.com/graphql"}}))
	require.Error(t, w.Write(&Result{Request: &navigation.Request{Method: "GET", URL: "https://example.com/about"}}))
	require.Error(t, w.Write(&Result{Request: &navigation.Request{Method: "GET", URL: "https://example.com/admin/users/42"}}))
	require.NoError(t, w.Close())

	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.Equal(t, "https://example.com/api/v1/users/42\nhttps://example.com/graphql\n", string(raw))
}

func TestStandardWriter_TagsInTemplateAndDSL(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "tmpl.txt")

	w, err := New(Options{
		TagEndpoints:         true,
		OutputTemplate:       "{{url}} [{{tags}}]",
		OutputMatchCondition: `contains(tags, "upload")`,
		OutputFile:           outPath,
		FieldConfig:          writeFieldConfig(t),
		ExtensionValidator:   extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	require.NoError(t, w.Write(&Result{Request: &navigation.Request{Method: "POST", URL: "https://example.com/api/upload"}}))
	require.Error(t, w.Write(&Result{Request: &navigation.Request{Method: "GET", URL: "https://example.com/login"}}))
	require.NoError(t, w.Close())

	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.Equal(t, "https://example.com/api/upload [api,upload]\n", string(raw))
}

func TestStandardWriter_NegatedDSLOnUntaggedResult(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "negated.txt")

	w, err := New(Options{
		TagEndpoints:         true,
		OutputMatchCondition: `!contains(tags, "login")`,
		OutputFile:           outPath,
		FieldConfig:          writeFieldConfig(t),
		ExtensionValidator:   extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	require.NoError(t, w.Write(&Result{Request: &navigation.Request{Method: "GET", URL: "https://example.com/about"}}))
	require.Error(t, w.Write(&Result{Request: &navigation.Request{Method: "GET", URL: "https://example.com/login"}}))
	require.NoError(t, w.Close())

	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.Equal(t, "https://example.com/about\n", string(raw))
}

func TestRequestsTagsOutput_DSLConditions(t *testing.T) {
	require.True(t, requestsTagsOutput(Options{OutputMatchCondition: `contains(tags, "upload")`}))
	require.True(t, requestsTagsOutput(Options{OutputFilterCondition: `!contains(tags, 'login')`}))
	require.True(t, requestsTagsOutput(Options{Fields: "url,tags"}))
	require.True(t, requestsTagsOutput(Options{OutputTemplate: "{{url}} [{{tags}}]"}))
	require.False(t, requestsTagsOutput(Options{OutputMatchCondition: `contains(body, "tags")`}))
	require.False(t, requestsTagsOutput(Options{OutputMatchCondition: `contains(body, 'tags')`}))
	require.False(t, requestsTagsOutput(Options{OutputMatchCondition: `contains(custom_tags, "x")`}))
}

func TestClassifyEndpointTags_ReviewRegressions(t *testing.T) {
	tests := []struct {
		name   string
		result *Result
		want   []string
	}{
		{
			name: "wordpress redirect_to param is tagged redirect-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/wp-login.php?redirect_to=https%3A%2F%2Fexample.com%2Fwp-admin%2F"},
			},
			want: []string{TagRedirectCandidate},
		},
		{
			name: "camelCase redirect params callbackUrl redirectUri successUrl return_uri",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/api/auth/signin?callbackUrl=https%3A%2F%2Fexample.com"},
			},
			want: []string{TagAPI, TagLogin, TagRedirectCandidate},
		},
		{
			name: "return_uri and redirectUri and successUrl",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/go?return_uri=/home&redirectUri=/x&successUrl=/ok"},
			},
			want: []string{TagRedirectCandidate},
		},
		{
			name: "camelCase strong SSRF params imageUrl webhookUrl fetchUrl",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/render?imageUrl=https://cdn.example.com/a.png"},
			},
			want: []string{TagSSRFCandidate},
		},
		{
			name: "swagger.json gets api and debug tags",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/swagger.json"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "application/json"},
				},
			},
			want: []string{TagAPI, TagDebug},
		},
		{
			name: "openapi.json and openapi.yaml get api tag",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/openapi.json"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "application/json"},
				},
			},
			want: []string{TagAPI},
		},
		{
			name: "jsessionid path parameter stripped before login classification",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/admin/login.jsp;jsessionid=1A2B3C"},
			},
			want: []string{TagAdmin, TagLogin},
		},
		{
			name: "jsessionid path parameter stripped before idor classification",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/orders/42;jsessionid=1A2B3C"},
			},
			want: []string{TagIDORCandidate},
		},
		{
			name: "19-digit snowflake ID is tagged idor-candidate",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/users/1790000000000000000"},
			},
			want: []string{TagIDORCandidate},
		},
		{
			name: "login form opened directly inside table is tagged login",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/portal"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Reader:  mustGoqueryDoc(t, `<table><form method="post" action="/session"><tr><td><input type="password" name="p"></td></tr></form></table>`),
				},
			},
			want: []string{TagLogin},
		},
		{
			name: "table password input belongs only to its preceding empty form",
			result: &Result{
				Request: &navigation.Request{Method: "GET", URL: "https://example.com/portal"},
				Response: &navigation.Response{
					Headers: navigation.Headers{"Content-Type": "text/html"},
					Reader:  mustGoqueryDoc(t, `<table><form action="/register"><tr><td><input type="password" name="p"></td></tr></form><form action="/session"></form></table>`),
				},
			},
			want: []string{TagRegister},
		},
		{
			name: "graphql body with comma or comment after query keyword is tagged graphql",
			result: &Result{
				Request: &navigation.Request{
					Method:  "POST",
					URL:     "https://example.com/rpc",
					Headers: map[string]string{"Content-Type": "application/json"},
					Body:    `{"query":"query,{me{id}}"}`,
				},
			},
			want: []string{TagAPI, TagGraphQL},
		},
		{
			name: "graphql body with comment after query keyword is tagged graphql",
			result: &Result{
				Request: &navigation.Request{
					Method:  "POST",
					URL:     "https://example.com/rpc",
					Headers: map[string]string{"Content-Type": "application/json"},
					Body:    "{\"query\":\"query#c\\n{me{id}}\"}",
				},
			},
			want: []string{TagAPI, TagGraphQL},
		},
		{
			name: "ordinary JSON search request starting with query or mutation is not graphql",
			result: &Result{
				Request: &navigation.Request{
					Method:  "POST",
					URL:     "https://example.com/search",
					Headers: map[string]string{"Content-Type": "application/json"},
					Body:    `{"query": "query performance tuning"}`,
				},
			},
			want: []string{TagAPI},
		},
		{
			name: "ordinary JSON search request starting with mutation is not graphql",
			result: &Result{
				Request: &navigation.Request{
					Method:  "POST",
					URL:     "https://example.com/search",
					Headers: map[string]string{"Content-Type": "application/json"},
					Body:    `{"query": "mutation testing in go"}`,
				},
			},
			want: []string{TagAPI},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyEndpointTags(tc.result)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestStandardWriter_InvalidMatchOrFilterTagReturnsError(t *testing.T) {
	_, err := New(Options{
		MatchTags:          []string{"idor"},
		FieldConfig:        writeFieldConfig(t),
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "idor-candidate")

	_, err = New(Options{
		FilterTags:         []string{"not-a-real-tag"},
		FieldConfig:        writeFieldConfig(t),
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "valid tags:")
}

func TestStandardWriter_ExistingCustomFieldNamedTagsStillWorks(t *testing.T) {
	// Ensure global CustomFieldsMap is clean after this test.
	t.Cleanup(func() {
		customFieldsMu.Lock()
		delete(CustomFieldsMap, "tags")
		customFieldsMu.Unlock()
	})

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "field-config.yaml")
	cfgYAML := "- name: tags\n  type: regex\n  part: body\n  regex:\n    - 'tag:([a-z]+)'\n"
	require.NoError(t, os.WriteFile(cfgPath, []byte(cfgYAML), 0o600))

	outPath := filepath.Join(dir, "out.txt")
	w, err := New(Options{
		Fields:             "tags",
		OutputFile:         outPath,
		FieldConfig:        cfgPath,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	res := &Result{
		Request: &navigation.Request{
			Method:       "GET",
			URL:          "https://example.com/login",
			CustomFields: map[string][]string{"tags": {"tag:beta"}},
		},
	}
	require.NoError(t, w.Write(res))
	require.NoError(t, w.Close())

	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.Equal(t, "tag:beta", strings.TrimSpace(string(raw)))

	// Template referencing custom "tags" field drops results without a custom match.
	tmplOut := filepath.Join(dir, "tmpl.txt")
	tw, err := New(Options{
		OutputTemplate:     "{{tags}} - {{url}}",
		OutputFile:         tmplOut,
		FieldConfig:        cfgPath,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	require.NoError(t, tw.Write(res))
	require.Error(t, tw.Write(&Result{
		Request: &navigation.Request{Method: "GET", URL: "https://example.com/no-match"},
	}))
	require.NoError(t, tw.Close())

	tmplRaw, err := os.ReadFile(tmplOut)
	require.NoError(t, err)
	require.Equal(t, "tag:beta - https://example.com/login\n", string(tmplRaw))
}

func TestStandardWriter_ResponseHeaderNamedTagsWorksWhenTaggingOff(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "hdr.txt")

	w, err := New(Options{
		OutputMatchCondition: `contains(tags, "prod")`,
		OutputFile:           outPath,
		FieldConfig:          writeFieldConfig(t),
		ExtensionValidator:   extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	require.NoError(t, w.Write(&Result{
		Request: &navigation.Request{Method: "GET", URL: "https://example.com/health"},
		Response: &navigation.Response{
			StatusCode: http.StatusOK,
			Headers:    navigation.Headers{"Tags": "prod,edge"},
			Body:       "ok",
		},
	}))
	require.Error(t, w.Write(&Result{
		Request: &navigation.Request{Method: "GET", URL: "https://example.com/dev"},
		Response: &navigation.Response{
			StatusCode: http.StatusOK,
			Headers:    navigation.Headers{"Tags": "staging"},
			Body:       "ok",
		},
	}))
	require.NoError(t, w.Close())

	raw, err := os.ReadFile(outPath)
	require.NoError(t, err)
	require.Equal(t, "https://example.com/health\n", string(raw))
}

func mustGoqueryDoc(t *testing.T, body string) *goquery.Document {
	t.Helper()
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(t, err)
	return doc
}
