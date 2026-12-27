package endpoints

import (
	"net/http"
	"net/url"
	"testing"
)

// extractWithType runs the extractor over a request that carries contentType.
func extractWithType(t *testing.T, method, rawURL, contentType string) map[string]any {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("could not parse %s: %s", rawURL, err)
	}
	req := &http.Request{
		Method: method,
		URL:    parsed,
		Header: http.Header{"Content-Type": []string{contentType}},
	}
	return New().Extract("", req, nil)
}

// TestStructuredSuffixMediaTypesAreRecognised checks that a media type that
// carries a structured suffix, such as application/problem+json, is treated as
// the JSON it is. Such a response used to be skipped entirely.
func TestStructuredSuffixMediaTypesAreRecognised(t *testing.T) {
	for _, contentType := range []string{
		"application/problem+json",
		"application/hal+json; charset=utf-8",
		"application/vnd.api+json",
	} {
		out := extractWithType(t, "GET", "https://example.com/widgets", contentType)
		if out == nil || out["class"] != "xhr" {
			t.Errorf("%s produced %#v, want an xhr endpoint", contentType, out)
		}
	}
}

// TestStructuredSuffixXMLIsRecognised checks the XML suffix the same way.
func TestStructuredSuffixXMLIsRecognised(t *testing.T) {
	out := extractWithType(t, "POST", "https://example.com/widgets", "application/atom+xml")
	if out == nil || out["class"] != "rest" {
		t.Fatalf("application/atom+xml produced %#v, want a rest endpoint", out)
	}
}

// TestMediaTypeParametersAreNotTheType checks that a parameter which happens to
// name another media type does not decide the class.
func TestMediaTypeParametersAreNotTheType(t *testing.T) {
	out := extractWithType(t, "POST", "https://example.com/widgets", `text/plain; note="text/xml"`)
	if out != nil {
		t.Fatalf("a text/plain response classified as %#v", out)
	}
	withCharset := extractWithType(t, "POST", "https://example.com/widgets", "text/xml; charset=utf-8")
	if withCharset == nil || withCharset["class"] != "rest" {
		t.Fatalf("text/xml with a charset produced %#v, want a rest endpoint", withCharset)
	}
}

// TestImageSuffixIsNotAnAPIDocument checks that an image with an XML suffix,
// such as an SVG badge served under an API path, is not reported as a REST
// endpoint.
func TestImageSuffixIsNotAnAPIDocument(t *testing.T) {
	for _, method := range []string{"GET", "POST"} {
		if out := extractWithType(t, method, "https://example.com/api/project_badges/measure", "image/svg+xml"); out != nil {
			t.Errorf("%s image/svg+xml classified as %#v", method, out)
		}
	}
}
