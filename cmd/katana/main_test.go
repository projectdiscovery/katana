package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

func writeLines(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

// storeURLs writes the urls through the real -store-field writer, which is
// what records the files the run wrote to.
func storeURLs(t *testing.T, dir, fields string, urls ...string) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	writer, err := output.New(output.Options{StoreFields: fields, StoreFieldDir: dir, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	for _, u := range urls {
		_ = writer.Write(&output.Result{Request: &navigation.Request{URL: u}})
	}
}

func TestDedupeStoredFieldsDedupesWrittenFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fields")
	storeURLs(t, dir, "url", "https://example.com/a", "https://example.com/b", "https://example.com/a")
	file := filepath.Join(dir, "https_example.com_url.txt")
	got, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Len(t, splitLines(string(got)), 3)

	dedupeStoredFields()

	got, err = os.ReadFile(file)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"https://example.com/a", "https://example.com/b"}, splitLines(string(got)))
}

func TestDedupeStoredFieldsLeavesFilesTheRunDidNotWrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fields")
	// files in the directory that this run never wrote to, one of them named
	// exactly like a stored file
	lookalike := filepath.Join(dir, "https_other.example_url.txt")
	notes := filepath.Join(dir, "notes.txt")
	writeLines(t, lookalike, "keep\nkeep\n")
	writeLines(t, notes, "keep\nkeep\n")

	storeURLs(t, dir, "url", "https://example.com/a", "https://example.com/a")
	dedupeStoredFields()

	written, err := os.ReadFile(filepath.Join(dir, "https_example.com_url.txt"))
	require.NoError(t, err)
	require.Equal(t, []string{"https://example.com/a"}, splitLines(string(written)))
	for _, path := range []string{lookalike, notes} {
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, 2, len(splitLines(string(got))), "%s was rewritten", filepath.Base(path))
	}
}

// a file the run opened but could not append to is not one of the files it
// wrote, so cleanup must not register it
func TestStoredFieldFilesSkipsAFileItCouldNotWrite(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fields")
	target := filepath.Join(dir, "https_example.com_url.txt")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	// a full device accepts the open and fails the write
	if err := os.Symlink("/dev/full", target); err != nil {
		t.Skip("no /dev/full on this platform")
	}

	storeURLs(t, dir, "url", "https://example.com/a")

	require.NotContains(t, output.StoredFieldFiles(), target)
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}
func TestCollectConfigExplicitFlags(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Generated default configs only contain commented examples and must not
	// mark any flags as explicit.
	defaultCfg := filepath.Join(dir, "default.yaml")
	require.NoError(t, os.WriteFile(defaultCfg, []byte("# katana config\n#depth: 3\n#dom-wait-time: 5\n"), 0o600))

	explicit := make(map[string]bool)
	collectConfigExplicitFlags(explicit, defaultCfg, filepath.Join(dir, "missing.yaml"))
	require.Empty(t, explicit)

	// Explicit keys (including false bools) are recorded; null keys are skipped.
	customCfg := filepath.Join(dir, "custom.yaml")
	require.NoError(t, os.WriteFile(customCfg, []byte("dom-wait-time: 9\nfilter-similar: false\ndepth:\n"), 0o600))

	collectConfigExplicitFlags(explicit, defaultCfg, customCfg)
	require.True(t, explicit["dom-wait-time"])
	require.True(t, explicit["filter-similar"])
	require.False(t, explicit["depth"])
}
