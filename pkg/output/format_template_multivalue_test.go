package output

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

func multiValueFieldConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "field-config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("- name: email\n  type: regex\n  part: response\n  regex:\n    - '([a-z]+@[a-z]+\\.example)'\n"), 0o644))
	return path
}

// A field can hold several values for one result, and the field output is one
// entry per value. The template map kept one entry per field name, so every
// value but the last was dropped: -f email printed both and -ot '{{email}}'
// printed one.
func TestOutputTemplatePrintsEveryValueOfAField(t *testing.T) {
	w, err := New(Options{
		OutputTemplate:     "{{email}} {{url}}",
		OutputFile:         filepath.Join(t.TempDir(), "out.txt"),
		FieldConfig:        multiValueFieldConfig(t),
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	writer := w.(*StandardWriter)
	t.Cleanup(func() { _ = writer.Close() })

	result := &Result{
		Request: &navigation.Request{
			URL:          "http://example.com/p",
			CustomFields: map[string][]string{"email": {"x@a.example", "y@b.example"}},
		},
	}
	out, err := writer.formatTemplate(result)
	require.NoError(t, err)
	require.Equal(t, "x@a.example, y@b.example http://example.com/p", string(out))
}

// One value renders as it did before, with no separator.
func TestOutputTemplatePrintsASingleValueUnchanged(t *testing.T) {
	w, err := New(Options{
		OutputTemplate:     "{{email}} {{url}}",
		OutputFile:         filepath.Join(t.TempDir(), "out.txt"),
		FieldConfig:        multiValueFieldConfig(t),
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	writer := w.(*StandardWriter)
	t.Cleanup(func() { _ = writer.Close() })

	result := &Result{
		Request: &navigation.Request{
			URL:          "http://example.com/p",
			CustomFields: map[string][]string{"email": {"x@a.example"}},
		},
	}
	out, err := writer.formatTemplate(result)
	require.NoError(t, err)
	require.Equal(t, "x@a.example http://example.com/p", string(out))
}
