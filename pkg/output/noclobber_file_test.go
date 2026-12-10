package output

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

// -no-clobber is documented as "do not overwrite output file". A file an
// earlier run wrote must survive a second run, which writes to the next free
// numbered sibling instead of truncating it.
func TestNoClobberKeepsExistingOutputFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.jsonl")
	require.NoError(t, os.WriteFile(path, []byte("earlier run\n"), 0644))

	writer, err := New(Options{
		JSON:               true,
		NoClobber:          true,
		OutputFile:         path,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	require.NoError(t, writer.Write(noClobberResult()))
	require.NoError(t, writer.Close())

	kept, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "earlier run\n", string(kept), "-no-clobber must not truncate the file an earlier run wrote")

	written, err := os.ReadFile(filepath.Join(dir, "out-1.jsonl"))
	require.NoError(t, err, "the run must write to the first free numbered sibling")
	require.Contains(t, string(written), "http://example.com/api/data.json")
}

func TestNoClobberKeepsExistingHARFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run.har")
	require.NoError(t, os.WriteFile(path, []byte("earlier run"), 0644))

	writer, err := New(Options{
		HARFile:            path,
		NoClobber:          true,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	require.NoError(t, writer.Write(noClobberResult()))
	require.NoError(t, writer.Close())

	kept, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "earlier run", string(kept), "-no-clobber must not truncate the HAR file an earlier run wrote")

	written, err := os.ReadFile(filepath.Join(dir, "run-1.har"))
	require.NoError(t, err, "the run must write its HAR to the first free numbered sibling")
	require.Contains(t, string(written), `"entries"`)
}

// A free path is used as named: -no-clobber changes nothing when there is
// nothing to clobber.
func TestNoClobberWritesTheNamedFileWhenFree(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.jsonl")

	writer, err := New(Options{
		JSON:               true,
		NoClobber:          true,
		OutputFile:         path,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	require.NoError(t, writer.Write(noClobberResult()))
	require.NoError(t, writer.Close())

	written, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(written), "http://example.com/api/data.json")

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "no sibling must be created when the named file is free")
}

func noClobberResult() *Result {
	return &Result{
		Request: &navigation.Request{
			URL:    "http://example.com/api/data.json",
			Method: http.MethodGet,
			Raw:    "GET /api/data.json HTTP/1.1",
		},
		Response: &navigation.Response{
			Resp:       &http.Response{StatusCode: http.StatusOK, Header: http.Header{}},
			StatusCode: http.StatusOK,
			Body:       `{"ok":true}`,
			Raw:        "HTTP/1.1 200 OK",
		},
	}
}
