package output

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

func newTemplateWriterForTag(t *testing.T, template string) *StandardWriter {
	t.Helper()
	w, err := New(Options{
		OutputTemplate:     template,
		OutputFile:         filepath.Join(t.TempDir(), "out.txt"),
		FieldConfig:        writeFieldConfig(t),
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	writer := w.(*StandardWriter)
	// the file stays open until the writer is closed, and a temporary
	// directory cannot be removed while it holds an open file
	t.Cleanup(func() { _ = writer.Close() })
	return writer
}

func templateResult(url string) *Result {
	return &Result{
		Request:  &navigation.Request{URL: url},
		Response: &navigation.Response{Resp: &http.Response{StatusCode: http.StatusOK}},
	}
}

// A tag is written with spaces around it as often as without, and both name
// the same field. Reading the tag as it was typed makes the second spelling
// an unknown tag, which drops the result instead of printing it.
func TestOutputTemplateTagWithSpacesRenders(t *testing.T) {
	for _, template := range []string{"{{url}}", "{{ url }}", "{{  url  }}"} {
		w := newTemplateWriterForTag(t, template)
		out, err := w.formatTemplate(templateResult("http://example.com/a"))
		require.NoError(t, err, "template %q", template)
		require.Equal(t, "http://example.com/a", string(out), "template %q", template)
	}
}

// A tag that names no field drops the result, which is intended. Printing
// nothing at all and saying nothing is what makes it hard to see why.
func TestOutputTemplateWarnsOnceAboutAnUnknownTag(t *testing.T) {
	w := newTemplateWriterForTag(t, "{{nofield}}")
	for _, url := range []string{"http://example.com/a", "http://example.com/b", "http://example.com/c"} {
		out, err := w.formatTemplate(templateResult(url))
		require.NoError(t, err)
		require.Empty(t, out)
	}
	require.Equal(t, map[string]struct{}{"nofield": {}}, w.warnedTemplateTags, "one warning per tag, not one per result")
}
