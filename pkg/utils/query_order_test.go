package utils

import "testing"

// With -iqp the query values are ignored, so the same parameters in another
// order are the same page.
func TestReplaceAllQueryParamIgnoresParamOrder(t *testing.T) {
	a := ReplaceAllQueryParam("https://example.com/x?b=2&a=1", "")
	b := ReplaceAllQueryParam("https://example.com/x?a=9&b=8", "")
	c := ReplaceAllQueryParam("https://example.com/x?a=1&b=2&a=3", "")
	if a != b || a != c {
		t.Errorf("same parameters give different keys: %q %q %q", a, b, c)
	}
	if d := ReplaceAllQueryParam("https://example.com/x?a=1&c=2", ""); d == a {
		t.Errorf("different parameters give the same key: %q", d)
	}
}
