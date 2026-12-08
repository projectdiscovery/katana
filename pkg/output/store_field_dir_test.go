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

// TestStoreFieldDirIsPerWriter ensures each writer stores per-host field
// files in its own directory: creating another writer with a different
// StoreFieldDir must not redirect writers created earlier.
func TestStoreFieldDirIsPerWriter(t *testing.T) {
	validator := extensions.NewValidator(nil, nil, false)
	dirA := t.TempDir()
	dirB := t.TempDir()
	writerA, err := New(Options{StoreFieldDir: dirA, StoreFields: "fqdn", ExtensionValidator: validator})
	require.NoError(t, err)
	_, err = New(Options{StoreFieldDir: dirB, StoreFields: "fqdn", ExtensionValidator: validator})
	require.NoError(t, err)

	err = writerA.Write(&Result{Request: &navigation.Request{Method: http.MethodGet, URL: "http://example.com/path"}})
	require.NoError(t, err)

	require.FileExists(t, filepath.Join(dirA, "http_example.com_fqdn.txt"))
	_, err = os.Stat(filepath.Join(dirB, "http_example.com_fqdn.txt"))
	require.True(t, os.IsNotExist(err), "writer A result must not land in writer B directory")
}

// TestStoreFieldDirConcurrentNew exercises New and Write concurrently so the
// race detector can catch a shared store-field directory.
func TestStoreFieldDirConcurrentNew(t *testing.T) {
	validator := extensions.NewValidator(nil, nil, false)
	const writers = 4
	dirs := make([]string, writers)
	for i := range dirs {
		dirs[i] = t.TempDir()
	}
	outputs := make([]Writer, writers)
	var wg sync.WaitGroup
	for i := range outputs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			w, err := New(Options{StoreFieldDir: dirs[i], StoreFields: "fqdn", ExtensionValidator: validator})
			if err == nil {
				outputs[i] = w
			}
		}(i)
	}
	wg.Wait()
	for i, w := range outputs {
		require.NotNil(t, w)
		require.NoError(t, w.Write(&Result{Request: &navigation.Request{Method: http.MethodGet, URL: "http://example.com/path"}}))
		require.FileExists(t, filepath.Join(dirs[i], "http_example.com_fqdn.txt"))
	}
}
