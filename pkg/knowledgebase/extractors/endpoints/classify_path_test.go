package endpoints

import (
	"reflect"
	"testing"
)

// TestAPIPathKeepsItsClassWithoutATrailingSlash checks that an API-looking path
// classifies the same way whether or not it ends in a slash: the slash is not
// part of the endpoint's identity, and a different class sends the response to
// a different extractor.
func TestAPIPathKeepsItsClassWithoutATrailingSlash(t *testing.T) {
	for _, path := range []string{"/api", "/v1", "/v2", "/v3", "/rest", "/rpc", "/oauth", "/.well-known", "/openapi"} {
		withSlash := classifyFor(t, "GET", "https://example.com"+path+"/")
		withoutSlash := classifyFor(t, "GET", "https://example.com"+path)
		if withSlash != "rest" {
			t.Errorf("%s/ classified as %q, want rest", path, withSlash)
		}
		if withoutSlash != withSlash {
			t.Errorf("%s classified as %q but %s/ as %q", path, withoutSlash, path, withSlash)
		}
	}
}

// TestAPIPathNeedsAWholeSegment checks that a segment which merely contains an
// API-looking word is not an API path.
func TestAPIPathNeedsAWholeSegment(t *testing.T) {
	for _, path := range []string{"/capital", "/v10", "/restore", "/oauth2callback"} {
		if class := classifyFor(t, "GET", "https://example.com"+path); class != "xhr" {
			t.Errorf("%s classified as %q, want xhr", path, class)
		}
	}
}

// TestQueryParameterNamesAreDecoded checks that a parameter name is reported as
// the client wrote it: "filter[name]" is one name, not the escaped spelling.
func TestQueryParameterNamesAreDecoded(t *testing.T) {
	out := extractFor(t, "GET", "https://example.com/x?filter%5Bname%5D=1&a+b=2&q=x&a%20b=3")
	params, _ := out["params"].([]string)
	want := []string{"filter[name]", "a b", "q"}
	if !reflect.DeepEqual(params, want) {
		t.Fatalf("params = %v, want %v", params, want)
	}
}

// TestQueryParameterNamesKeepUndecodableBytes checks that a name whose decoded
// bytes are not valid UTF-8 keeps its escaped spelling, so two such names stay
// apart.
func TestQueryParameterNamesKeepUndecodableBytes(t *testing.T) {
	out := extractFor(t, "GET", "https://example.com/x?a%FF=1&a%FE=2&ok%20name=3")
	params, _ := out["params"].([]string)
	want := []string{"a%FF", "a%FE", "ok name"}
	if !reflect.DeepEqual(params, want) {
		t.Fatalf("params = %v, want %v", params, want)
	}
}
