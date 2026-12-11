package output

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
)

// -f key, value and kv print the query parameters in the order of the URL.
// -store-field has to write the same lines, in the same order, so that the
// key, value and kv files line up with each other and between runs.
func TestStoreFieldsQueryKeepsURLOrder(t *testing.T) {
	const target = "https://example.com/a?id=1&token=2&page=3&sort=4&q=5&lang=6&x=7&y=8"
	want := map[string]string{
		"key":   "id\ntoken\npage\nsort\nq\nlang\nx\ny\n",
		"value": "1\n2\n3\n4\n5\n6\n7\n8\n",
		"kv":    "id=1\ntoken=2\npage=3\nsort=4\nq=5\nlang=6\nx=7\ny=8\n",
	}
	for run := 0; run < 20; run++ {
		dir := t.TempDir()
		storeFields(&Result{Request: &navigation.Request{URL: target}}, []string{"key", "value", "kv"}, dir)
		for field, expected := range want {
			data, err := os.ReadFile(filepath.Join(dir, "https_example.com_"+field+".txt"))
			if err != nil {
				t.Fatalf("%s: %v", field, err)
			}
			if string(data) != expected {
				t.Fatalf("run %d: %s stored %q, want %q", run, field, strings.ReplaceAll(string(data), "\n", `\n`), strings.ReplaceAll(expected, "\n", `\n`))
			}
		}
	}
}

// The control: a URL with a single parameter has only one order.
func TestStoreFieldsSingleQueryParameter(t *testing.T) {
	dir := t.TempDir()
	storeFields(&Result{Request: &navigation.Request{URL: "https://example.com/a?id=1"}}, []string{"key", "value", "kv"}, dir)
	for field, expected := range map[string]string{"key": "id\n", "value": "1\n", "kv": "id=1\n"} {
		data, err := os.ReadFile(filepath.Join(dir, "https_example.com_"+field+".txt"))
		if err != nil {
			t.Fatalf("%s: %v", field, err)
		}
		if string(data) != expected {
			t.Errorf("%s stored %q, want %q", field, data, expected)
		}
	}
}

// Malformed segments that url.ParseQuery discards (semicolon-containing
// segments or invalid percent-escapes in values) must not claim an earlier
// position for a key that later appears in a valid pair.
func TestStoreFieldsQueryOrderSkipsMalformedSegments(t *testing.T) {
	cases := []struct {
		name   string
		target string
	}{
		{name: "semicolon", target: "https://example.com/a?z=0;a=bad&b=2&a=3"},
		{name: "bad_value_escape", target: "https://example.com/a?a=%ZZ&b=2&a=3"},
	}
	want := map[string]string{
		"key":   "b\na\n",
		"value": "2\n3\n",
		"kv":    "b=2\na=3\n",
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			storeFields(&Result{Request: &navigation.Request{URL: tc.target}}, []string{"key", "value", "kv"}, dir)
			for field, expected := range want {
				data, err := os.ReadFile(filepath.Join(dir, "https_example.com_"+field+".txt"))
				if err != nil {
					t.Fatalf("%s: %v", field, err)
				}
				if string(data) != expected {
					t.Errorf("%s stored %q, want %q", field, strings.ReplaceAll(string(data), "\n", `\n`), strings.ReplaceAll(expected, "\n", `\n`))
				}
			}
		})
	}
}
