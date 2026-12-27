package endpoints

import (
	"net/http"
	"net/url"
	"testing"
)

// extractFor runs the extractor over a request with a JSON content type.
func extractFor(t *testing.T, method, rawURL string) map[string]any {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("could not parse %s: %s", rawURL, err)
	}
	req := &http.Request{
		Method: method,
		URL:    parsed,
		Header: http.Header{"Content-Type": []string{"application/json"}},
	}
	out := New().Extract("", req, nil)
	if out == nil {
		t.Fatalf("%s %s produced no output", method, rawURL)
	}
	return out
}

// classifyFor returns the class the extractor gives a JSON request.
func classifyFor(t *testing.T, method, rawURL string) string {
	t.Helper()
	class, _ := extractFor(t, method, rawURL)["class"].(string)
	return class
}
