package output

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

func templateWriter(t *testing.T, tmpl string) (Writer, string) {
	t.Helper()
	dir := t.TempDir()
	out := filepath.Join(dir, "out.txt")
	writer, err := New(Options{
		OutputTemplate:     tmpl,
		OutputFile:         out,
		FieldConfig:        writeFieldConfig(t),
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	return writer, out
}

func TestOutputTemplateKeepsResultsWithoutAFieldValue(t *testing.T) {
	writer, out := templateWriter(t, "{{url}} file={{file}} q={{qpath}}")
	require.NoError(t, writer.Write(&Result{Request: &navigation.Request{URL: "http://example.com/dir/"}}))
	require.NoError(t, writer.Write(&Result{Request: &navigation.Request{URL: "http://example.com/a.js?x=1"}}))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, "http://example.com/dir/ file= q=\nhttp://example.com/a.js?x=1 file=a.js q=/a.js?x=1\n", string(data))
}

func TestOutputTemplateDropsResultsWithAnUnknownTag(t *testing.T) {
	writer, out := templateWriter(t, "{{url}} {{nope}}")
	require.Error(t, writer.Write(&Result{Request: &navigation.Request{URL: "http://example.com/"}}))
	require.NoError(t, writer.Close())
	data, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Empty(t, data)
}

// A custom field has a value only on the request that carries it, so a result
// without one must still be dropped by a template that names it. Otherwise the
// README's -output-template '{{email}} - {{url}}' example prints every crawled
// URL with an empty email instead of the pages that had one.
func TestOutputTemplateDropsResultsWithoutACustomFieldValue(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, "field-config.yaml")
	require.NoError(t, os.WriteFile(config, []byte(`- name: email
  type: regex
  part: response
  regex:
    - '([a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+\.[a-zA-Z0-9_-]+)'
`), 0o644))
	out := filepath.Join(dir, "out.txt")
	writer, err := New(Options{
		OutputTemplate:     "{{email}} - {{url}}",
		OutputFile:         out,
		FieldConfig:        config,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	// the whole crawl has no email field, so it writes nothing
	require.Error(t, writer.Write(&Result{Request: &navigation.Request{URL: "http://example.com/page"}}))
	require.NoError(t, writer.Write(&Result{Request: &navigation.Request{
		URL:          "http://example.com/mail",
		CustomFields: map[string][]string{"email": {"a@example.com"}},
	}}))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, "a@example.com - http://example.com/mail\n", string(data))
}
