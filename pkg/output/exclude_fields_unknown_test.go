package output

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

type excludeFieldWarnings struct {
	bytes.Buffer
}

func (w *excludeFieldWarnings) Write(data []byte, level levels.Level) {
	if level == levels.LevelWarning {
		_, _ = w.Buffer.Write(data)
	}
}

func captureExcludeWarnings(t *testing.T) *excludeFieldWarnings {
	t.Helper()
	buf := &excludeFieldWarnings{}
	logger := &gologger.Logger{}
	logger.SetWriter(buf)
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetMaxLevel(levels.LevelWarning)
	previous := gologger.DefaultLogger
	gologger.DefaultLogger = logger
	t.Cleanup(func() { gologger.DefaultLogger = previous })
	return buf
}

// -eof takes the field names -lof prints. A name that is not one of them is
// ignored, so a typo leaves in the output the very field the run meant to
// exclude, and nothing says so.
func TestExcludeOutputFieldsSaysWhenANameIsNotAField(t *testing.T) {
	warnings := captureExcludeWarnings(t)
	writer, err := New(Options{
		JSON:                true,
		ExcludeOutputFields: []string{"body", "boddy"},
		OutputFile:          filepath.Join(t.TempDir(), "out.jsonl"),
		FieldConfig:         writeFieldConfig(t),
		ExtensionValidator:  extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	require.NoError(t, writer.Close())

	out := warnings.String()
	require.Contains(t, out, `-eof "boddy" names no output field`, "the unknown name is reported: %q", out)
	require.NotContains(t, out, `-eof "body"`, "a real field is not reported: %q", out)
}

// A name the request or the response carries is a field too.
func TestExcludeOutputFieldsAcceptsNestedNames(t *testing.T) {
	warnings := captureExcludeWarnings(t)
	writer, err := New(Options{
		JSON:                true,
		ExcludeOutputFields: []string{"raw", "statuscode", "url", "timestamp"},
		OutputFile:          filepath.Join(t.TempDir(), "out.jsonl"),
		FieldConfig:         writeFieldConfig(t),
		ExtensionValidator:  extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.Empty(t, warnings.String(), "no warning for fields the result carries: %q", warnings.String())
}
