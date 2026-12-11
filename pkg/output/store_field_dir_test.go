package output

import (
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

// writeFieldConfig writes a complete, valid custom field config and returns
// its path, so tests never touch the default field-config.yaml in HOME.
func writeFieldConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "field-config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("[]\n"), 0o644))
	return path
}

// TestStoreFieldDirIsPerWriter ensures each writer stores per-host field
// files in its own directory: creating another writer with a different
// StoreFieldDir must not redirect writers created earlier.
func TestStoreFieldDirIsPerWriter(t *testing.T) {
	validator := extensions.NewValidator(nil, nil, false)
	dirA := t.TempDir()
	dirB := t.TempDir()
	writerA, err := New(Options{StoreFieldDir: dirA, StoreFields: "fqdn", ExtensionValidator: validator, FieldConfig: writeFieldConfig(t)})
	require.NoError(t, err)
	_, err = New(Options{StoreFieldDir: dirB, StoreFields: "fqdn", ExtensionValidator: validator, FieldConfig: writeFieldConfig(t)})
	require.NoError(t, err)

	err = writerA.Write(&Result{Request: &navigation.Request{Method: http.MethodGet, URL: "http://example.com/path"}})
	require.NoError(t, err)

	require.FileExists(t, filepath.Join(dirA, "http_example.com_fqdn.txt"))
	_, err = os.Stat(filepath.Join(dirB, "http_example.com_fqdn.txt"))
	require.True(t, os.IsNotExist(err), "writer A result must not land in writer B directory")
}

// TestStoreFieldDirConcurrentNew exercises New and Write concurrently so the
// race detector can catch a shared store-field directory. The field config
// is written in full before the workers start: New only reads it.
func TestStoreFieldDirConcurrentNew(t *testing.T) {
	validator := extensions.NewValidator(nil, nil, false)
	fieldConfig := writeFieldConfig(t)
	const writers = 4
	dirs := make([]string, writers)
	for i := range dirs {
		dirs[i] = t.TempDir()
	}
	outputs := make([]Writer, writers)
	errs := make([]error, writers)
	var wg sync.WaitGroup
	for i := range outputs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			outputs[i], errs[i] = New(Options{StoreFieldDir: dirs[i], StoreFields: "fqdn", ExtensionValidator: validator, FieldConfig: fieldConfig})
		}(i)
	}
	wg.Wait()
	for i, w := range outputs {
		require.NoError(t, errs[i])
		require.NotNil(t, w)
		require.NoError(t, w.Write(&Result{Request: &navigation.Request{Method: http.MethodGet, URL: "http://example.com/path"}}))
		require.FileExists(t, filepath.Join(dirs[i], "http_example.com_fqdn.txt"))
	}
}

// TestStoreFieldDirUnusableIsReported ensures an unusable -store-field-dir is
// reported when the writer is created, the way an unusable -store-response-dir
// is, instead of letting every per-host field file fail to open unnoticed.
func TestStoreFieldDirUnusableIsReported(t *testing.T) {
	validator := extensions.NewValidator(nil, nil, false)
	blocker := filepath.Join(t.TempDir(), "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("not a directory"), 0o644))

	t.Run("path is an existing file", func(t *testing.T) {
		writer, err := New(Options{StoreFieldDir: blocker, StoreFields: "fqdn", ExtensionValidator: validator, FieldConfig: writeFieldConfig(t)})
		require.Error(t, err)
		require.Contains(t, err.Error(), "store field directory")
		require.Nil(t, writer)
	})

	t.Run("a parent is an existing file", func(t *testing.T) {
		writer, err := New(Options{StoreFieldDir: filepath.Join(blocker, "fields"), StoreFields: "fqdn", ExtensionValidator: validator, FieldConfig: writeFieldConfig(t)})
		require.Error(t, err)
		require.Contains(t, err.Error(), "store field directory")
		require.Nil(t, writer)
	})
}
