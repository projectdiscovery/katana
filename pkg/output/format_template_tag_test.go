package output

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

func newTemplateWriterForTag(t *testing.T, template string, fieldConfig string) *StandardWriter {
	t.Helper()
	if fieldConfig == "" {
		fieldConfig = writeFieldConfig(t)
	}
	w, err := New(Options{
		OutputTemplate:     template,
		OutputFile:         filepath.Join(t.TempDir(), "out.txt"),
		FieldConfig:        fieldConfig,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	writer := w.(*StandardWriter)
	// the file stays open until the writer is closed, and a temporary
	// directory cannot be removed while it holds an open file
	t.Cleanup(func() { _ = writer.Close() })
	return writer
}

// captureWarnings sends gologger's warning output to a buffer for the test's
// duration.
func captureWarnings(t *testing.T) *storeResponseWarnings {
	t.Helper()
	buf := &storeResponseWarnings{}
	logger := &gologger.Logger{}
	logger.SetWriter(buf)
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetMaxLevel(levels.LevelWarning)
	previous := gologger.DefaultLogger
	gologger.DefaultLogger = logger
	t.Cleanup(func() { gologger.DefaultLogger = previous })
	return buf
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
		w := newTemplateWriterForTag(t, template, "")
		out, err := w.formatTemplate(templateResult("http://example.com/a"))
		require.NoError(t, err, "template %q", template)
		require.Equal(t, "http://example.com/a", string(out), "template %q", template)
	}
}

// A tag that names no field drops the result, which is intended. Printing
// nothing at all and saying nothing is what makes it hard to see why, so the
// run says it once, and the count is of the messages that were written rather
// than of the entries in the map that suppresses the repeats.
func TestOutputTemplateWarnsOnceAboutAnUnknownTag(t *testing.T) {
	warnings := captureWarnings(t)
	w := newTemplateWriterForTag(t, "{{nofield}}", "")
	for _, url := range []string{"http://example.com/a", "http://example.com/b", "http://example.com/c"} {
		out, err := w.formatTemplate(templateResult(url))
		require.NoError(t, err)
		require.Empty(t, out)
	}
	require.Equal(t, 1, strings.Count(warnings.String(), `"nofield" is not a field`), "one warning for three results: %q", warnings.String())
}

// A registered custom field is a field. A result that has no value for it is
// dropped, which is what -output-template '{{email}} - {{url}}' expects, but
// the tag is valid and must not be reported as unknown.
func TestOutputTemplateDoesNotWarnAboutACustomFieldWithoutAValue(t *testing.T) {
	config := filepath.Join(t.TempDir(), "field-config.yaml")
	require.NoError(t, os.WriteFile(config, []byte("- name: email\n  type: regex\n  part: body\n  regex:\n    - '[a-z]+@[a-z]+\\.example'\n"), 0o644))
	warnings := captureWarnings(t)
	w := newTemplateWriterForTag(t, "{{email}} - {{url}}", config)

	out, err := w.formatTemplate(templateResult("http://example.com/a"))
	require.NoError(t, err)
	require.Empty(t, out, "a result without a value for the custom field is still dropped")
	require.NotContains(t, warnings.String(), "is not a field", "a registered custom field is not an unknown tag")
}

// A result is dropped when a tag of the template names no field, and the drop
// must not hide the rest of the template: a typo next to a registered custom
// field the result has no value for is still named.
func TestOutputTemplateWarnsAboutEveryUnknownTagBeforeDropping(t *testing.T) {
	config := filepath.Join(t.TempDir(), "field-config.yaml")
	require.NoError(t, os.WriteFile(config, []byte("- name: email\n  type: regex\n  part: body\n  regex:\n    - '[a-z]+@[a-z]+\\.example'\n"), 0o644))
	warnings := captureWarnings(t)
	w := newTemplateWriterForTag(t, "{{email}} {{typo}}", config)

	out, err := w.formatTemplate(templateResult("http://example.com/a"))
	require.NoError(t, err)
	require.Empty(t, out, "a result without a value for the custom field is still dropped")
	require.Contains(t, warnings.String(), `"typo" is not a field`, "the tag after the dropped field is still reported")
}
