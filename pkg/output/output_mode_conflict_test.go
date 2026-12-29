package output

import (
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

// Two output modes can be set at once, and one of them wins in silence: the
// run looks like it honoured the other. Each combination says which one was
// used.
func TestOutputModesSayWhichOneWins(t *testing.T) {
	for _, tc := range []struct {
		name     string
		options  Options
		expected string
	}{
		{"template over jsonl", Options{OutputTemplate: "{{url}}", JSON: true}, "-ot and -j are both set"},
		{"template over field", Options{OutputTemplate: "{{url}}", Fields: "url"}, "-ot and -f are both set"},
		{"jsonl over field", Options{JSON: true, Fields: "url"}, "-j and -f are both set"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warnings := captureExcludeWarnings(t)
			tc.options.OutputFile = filepath.Join(t.TempDir(), "out.txt")
			tc.options.FieldConfig = writeFieldConfig(t)
			tc.options.ExtensionValidator = extensions.NewValidator(nil, nil, true)
			writer, err := New(tc.options)
			require.NoError(t, err)
			require.NoError(t, writer.Close())
			require.Contains(t, warnings.String(), tc.expected, "warnings: %q", warnings.String())
		})
	}
}

// One output mode on its own says nothing.
func TestSingleOutputModeIsSilent(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options Options
	}{
		{"template only", Options{OutputTemplate: "{{url}}"}},
		{"jsonl only", Options{JSON: true}},
		{"field only", Options{Fields: "url"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warnings := captureExcludeWarnings(t)
			tc.options.OutputFile = filepath.Join(t.TempDir(), "out.txt")
			tc.options.FieldConfig = writeFieldConfig(t)
			tc.options.ExtensionValidator = extensions.NewValidator(nil, nil, true)
			writer, err := New(tc.options)
			require.NoError(t, err)
			require.NoError(t, writer.Close())
			require.Empty(t, warnings.String(), "no warning for one mode: %q", warnings.String())
		})
	}
}
