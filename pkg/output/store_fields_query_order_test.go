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
