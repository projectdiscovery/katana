package output

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCreateDirNameNoClobberPicksNextNumber(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "katana_response")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0644))
	require.NoError(t, os.MkdirAll(filepath.Join(base, "katana_response1"), 0755))

	require.Equal(t, filepath.Join(base, "katana_response2"), createDirNameNoClobber(dir))
}

func TestCreateDirNameNoClobberUnreadableParent(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can list any directory")
	}
	base := t.TempDir()
	parent := filepath.Join(base, "parent")
	dir := filepath.Join(parent, "katana_response")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0644))
	require.NoError(t, os.Chmod(parent, 0111))
	defer func() { _ = os.Chmod(parent, 0755) }()

	// the sibling directories cannot be listed, so the store must stay in
	// the requested directory rather than escaping into the working dir
	require.Equal(t, dir, createDirNameNoClobber(dir))
}
