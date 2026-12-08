package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

func writeLines(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func TestDedupeStoredFieldsCustomDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fields")
	file := filepath.Join(dir, "https_example.com_url.txt")
	writeLines(t, file, "https://example.com/a\nhttps://example.com/b\nhttps://example.com/a\n")

	dedupeStoredFields(&types.Options{StoreFields: "url", StoreFieldDir: dir})

	got, err := os.ReadFile(file)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"https://example.com/a", "https://example.com/b"}, splitLines(string(got)))
}

func TestDedupeStoredFieldsDefaultDir(t *testing.T) {
	t.Chdir(t.TempDir())
	file := filepath.Join(defaultStoreFieldDir, "https_example.com_url.txt")
	writeLines(t, file, "https://example.com/a\nhttps://example.com/a\n")

	dedupeStoredFields(&types.Options{StoreFields: "url"})

	got, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Equal(t, []string{"https://example.com/a"}, splitLines(string(got)))
}

func TestDedupeStoredFieldsSkipsOtherDirs(t *testing.T) {
	t.Chdir(t.TempDir())
	stale := filepath.Join(defaultStoreFieldDir, "https_old.example_url.txt")
	writeLines(t, stale, "x\nx\n")
	custom := filepath.Join(t.TempDir(), "fields", "f.txt")
	writeLines(t, custom, "y\ny\n")

	// no -store-field: nothing was written, so nothing is touched
	dedupeStoredFields(&types.Options{StoreFieldDir: filepath.Dir(custom)})
	// custom dir set: the leftover default dir is not the run's output
	dedupeStoredFields(&types.Options{StoreFields: "url", StoreFieldDir: filepath.Dir(custom)})

	got, err := os.ReadFile(stale)
	require.NoError(t, err)
	require.Equal(t, "x\nx\n", string(got))
}

func TestDedupeStoredFieldsLeavesUnrelatedFilesAlone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fields")
	stored := filepath.Join(dir, "https_example.com_url.txt")
	otherField := filepath.Join(dir, "https_example.com_path.txt")
	notes := filepath.Join(dir, "notes.txt")
	similar := filepath.Join(dir, "report_url.txt")
	writeLines(t, stored, "https://example.com/a\nhttps://example.com/a\n")
	writeLines(t, otherField, "/a\n/a\n")
	writeLines(t, notes, "keep\nkeep\n")
	writeLines(t, similar, "keep\nkeep\n")

	dedupeStoredFields(&types.Options{StoreFields: "url", StoreFieldDir: dir})

	got, err := os.ReadFile(stored)
	require.NoError(t, err)
	require.Equal(t, []string{"https://example.com/a"}, splitLines(string(got)))
	for _, path := range []string{otherField, notes, similar} {
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, 2, len(splitLines(string(got))), "%s was rewritten", filepath.Base(path))
	}
}

func TestDedupeStoredFieldsMultipleFields(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fields")
	urlFile := filepath.Join(dir, "https_example.com_url.txt")
	pathFile := filepath.Join(dir, "https_example.com_path.txt")
	writeLines(t, urlFile, "u\nu\n")
	writeLines(t, pathFile, "p\np\n")

	dedupeStoredFields(&types.Options{StoreFields: "url, path", StoreFieldDir: dir})

	for _, path := range []string{urlFile, pathFile} {
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Len(t, splitLines(string(got)), 1)
	}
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
