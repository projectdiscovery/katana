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
