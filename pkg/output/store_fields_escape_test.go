package output

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
)

// The -f path keeps an escaped fragment as written
// (TestUfileKeepsEscapedFragment). -store-field writes the same fields through
// getValueForField, so it has to produce the same value instead of escaping
// the fragment a second time.
func TestStoreFieldsKeepsEscapedFragment(t *testing.T) {
	for _, tc := range []struct{ url, field, file string }{
		{"https://example.com/a.html#section%201", "ufile", "https_example.com_ufile.txt"},
		{"https://example.com/a.html?x=1#section%201", "qurl", "https_example.com_qurl.txt"},
	} {
		dir := t.TempDir()
		storeFields(&Result{Request: &navigation.Request{URL: tc.url}}, []string{tc.field}, dir)
		data, err := os.ReadFile(filepath.Join(dir, tc.file))
		if err != nil {
			t.Fatalf("%s: %v", tc.field, err)
		}
		if got, want := string(data), tc.url+"\n"; got != want {
			t.Errorf("%s stored %q, want %q", tc.field, got, want)
		}
	}
}

func TestStoreFieldsKeepsEscapedDirectory(t *testing.T) {
	dir := t.TempDir()
	storeFields(&Result{Request: &navigation.Request{URL: "https://example.com/a%2Fb%20c/report.html?x=1#top"}}, []string{"udir"}, dir)
	data, err := os.ReadFile(filepath.Join(dir, "https_example.com_udir.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(data), "https://example.com/a%2Fb%20c/\n"; got != want {
		t.Errorf("udir stored %q, want %q", got, want)
	}
}
