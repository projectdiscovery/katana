package extensions

import "testing"

// An extension with a dot in it, such as tar.gz or min.js, is matched against
// the whole file name suffix. path.Ext only returns the last part (.gz), so
// such an entry never applied.
func TestMultiDotExtensions(t *testing.T) {
	tests := []struct {
		name  string
		match []string
		skip  []string
		url   string
		want  bool
	}{
		{"filter tar.gz", nil, []string{"tar.gz"}, "https://example.com/a.tar.gz", false},
		{"filter tar.gz keeps plain gz", nil, []string{"tar.gz"}, "https://example.com/a.gz", true},
		{"filter .min.js", nil, []string{".min.js"}, "https://example.com/a.min.js", false},
		{"filter .min.js keeps plain js", nil, []string{".min.js"}, "https://example.com/a.js", true},
		{"match tar.gz", []string{"tar.gz"}, nil, "https://example.com/a.tar.gz", true},
		{"match tar.gz rejects gz", []string{"tar.gz"}, nil, "https://example.com/a.gz", false},
		{"match gz still matches tar.gz", []string{"gz"}, nil, "https://example.com/a.tar.gz", true},
		{"directory with a dot is not a file", nil, []string{"b"}, "https://example.com/a.b/", true},
		{"single dot unchanged", nil, []string{"png"}, "https://example.com/a.png?x=1.tar.gz", false},
	}
	for _, tc := range tests {
		v := NewValidator(tc.match, tc.skip, true)
		if got := v.ValidatePath(tc.url); got != tc.want {
			t.Errorf("%s: ValidatePath(%q) = %v, want %v", tc.name, tc.url, got, tc.want)
		}
	}
}
