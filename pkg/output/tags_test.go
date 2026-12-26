package output

import (
	"encoding/json"
	"net/http"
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
