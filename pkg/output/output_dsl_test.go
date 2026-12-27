package output

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/stretchr/testify/require"
)

func TestResultToMapDeterministicResponsePrecedence(t *testing.T) {
	res := Result{
		Request: &navigation.Request{
			Method:  "POST",
			URL:     "https://example.com/submit",
			Body:    "req_field=req_value",
			Raw:     "POST /submit HTTP/1.1\r\n\r\nreq_field=req_value",
			Headers: map[string]string{"X-Req": "1"},
		},
		Response: &navigation.Response{
			StatusCode:    200,
			Body:          "<html>resp_marker</html>",
			Raw:           "HTTP/1.1 200 OK\r\nContent-Length: 24\r\n\r\n<html>resp_marker</html>",
			ContentLength: 24,
			Headers: navigation.Headers{
				"Content-Type":   "text/html",
				"Content-Length": "24",
			},
		},
	}

	for i := 0; i < 50; i++ {
		m, err := resultToMap(res)
		require.NoError(t, err)
		require.Equal(t, res.Response.Body, m["body"])
		require.Equal(t, res.Response.Raw, m["raw"])
		require.Equal(t, int64(24), m["content_length"])
		require.Equal(t, "https://example.com/submit", m["endpoint"])
		require.Equal(t, "https://example.com/submit", m["url"])
		require.Equal(t, "text/html", m["content_type"])
		require.Equal(t, res.Response.Headers, m["headers"])
		require.True(t, evalDslExpr(&res, "contains(body, 'resp_marker') && contains(raw, '200 OK') && content_length > 10"))
	}

	emptyBodyRes := Result{
		Request: &navigation.Request{
			Method: "POST",
			URL:    "https://example.com/empty",
			Body:   "req_only",
		},
		Response: &navigation.Response{
			StatusCode: 204,
			Body:       "",
		},
	}
	for i := 0; i < 50; i++ {
		m, err := resultToMap(emptyBodyRes)
		require.NoError(t, err)
		require.Equal(t, "", m["body"])
	}
}

func TestResultToMapNestedMapsDoNotOverrideTypedOrHeaderFields(t *testing.T) {
	respForms := []navigation.Form{
		{Method: "POST", Action: "/login", Parameters: []string{"user"}},
	}
	res := Result{
		Request: &navigation.Request{
			Method: "POST",
			URL:    "https://example.com/start",
			Body:   "req_body",
			Headers: map[string]string{
				"X-Req": "req-val",
			},
		},
		Response: &navigation.Response{
			StatusCode:    200,
			Body:          `{"ok":true}`,
			ContentLength: 11,
			Forms:         respForms,
			Headers: navigation.Headers{
				"Content-Type": "application/json; charset=utf-8",
			},
			KnowledgeBase: map[string]any{
				"Forms": []string{"classifier-form"},
				"endpoints": map[string]any{
					"class":        "rest",
					"method":       "GET",
					"url":          "https://example.com/final",
					"content_type": "application/json",
					"auth":         "bearer",
				},
			},
			Extra: map[string]any{
				"body":           "extra-body",
				"content_length": int64(999),
				"custom_tag":     "from-extra",
			},
		},
	}

	for i := 0; i < 50; i++ {
		m, err := resultToMap(res)
		require.NoError(t, err)
		require.Equal(t, respForms, m["forms"])
		require.Equal(t, `{"ok":true}`, m["body"])
		require.Equal(t, int64(11), m["content_length"])
		require.Equal(t, "POST", m["method"])
		require.Equal(t, "https://example.com/start", m["url"])
		require.Equal(t, "application/json; charset=utf-8", m["content_type"])
		require.Equal(t, "rest", m["class"])
		require.Equal(t, "bearer", m["auth"])
		require.Equal(t, "from-extra", m["custom_tag"])
		require.True(t, evalDslExpr(&res, "contains(body, 'ok') && content_type == 'application/json; charset=utf-8' && url == 'https://example.com/start' && method == 'POST' && class == 'rest' && custom_tag == 'from-extra'"))
	}

	// Empty typed Response.Forms still takes precedence over KnowledgeBase["Forms"].
	emptyFormsRes := res
	respCopy := *res.Response
	respCopy.Forms = nil
	emptyFormsRes.Response = &respCopy
	for i := 0; i < 50; i++ {
		m, err := resultToMap(emptyFormsRes)
		require.NoError(t, err)
		require.Equal(t, []navigation.Form(nil), m["forms"])
	}
}

func TestResultToMapResponseHeadersDoNotOverrideRequestFields(t *testing.T) {
	res := Result{
		Request: &navigation.Request{
			Method:       "POST",
			URL:          "https://example.com/submit",
			CustomFields: map[string][]string{"email": {"real@example.com"}},
		},
		Response: &navigation.Response{
			StatusCode: 200,
			Headers: navigation.Headers{
				"Url":          "https://attacker.example/fake",
				"Endpoint":     "https://attacker.example/endpoint",
				"Method":       "GET",
				"CustomFields": "hijacked",
				"Server":       "example",
			},
		},
	}

	m, err := resultToMap(res)
	require.NoError(t, err)
	require.Equal(t, "https://example.com/submit", m["url"])
	require.Equal(t, "https://example.com/submit", m["endpoint"])
	require.Equal(t, "POST", m["method"])
	require.Equal(t, res.Request.CustomFields, m["custom_fields"])
	require.Equal(t, "example", m["server"])
	require.True(t, evalDslExpr(&res, "url == 'https://example.com/submit' && endpoint == 'https://example.com/submit' && method == 'POST'"))
	require.False(t, evalDslExpr(&res, "url == 'https://attacker.example/fake'"))
}
