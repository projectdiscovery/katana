package output

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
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

func TestCreateDirNameNoClobberUnlistableParent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod-based permission setup is not effective on windows")
	}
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

	// an execute-only parent cannot be listed, but its entries can still be
	// probed, so a numbered sibling must be picked instead of clobbering
	// the existing directory
	require.Equal(t, filepath.Join(parent, "katana_response1"), createDirNameNoClobber(dir))
}

func TestCreateDirNameNoClobberInaccessibleParent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod-based permission setup is not effective on windows")
	}
	if os.Getuid() == 0 {
		t.Skip("root can access any directory")
	}
	base := t.TempDir()
	parent := filepath.Join(base, "parent")
	dir := filepath.Join(parent, "katana_response")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0644))
	require.NoError(t, os.Chmod(parent, 0000))
	defer func() { _ = os.Chmod(parent, 0755) }()

	// neither the parent nor its entries can be inspected; keep the
	// requested directory rather than escaping into the working dir
	require.Equal(t, dir, createDirNameNoClobber(dir))
}

func TestCreateDirNameNoClobberDanglingSymlinkCandidate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on windows")
	}
	if os.Getuid() == 0 {
		t.Skip("root can list any directory")
	}
	base := t.TempDir()
	parent := filepath.Join(base, "parent")
	dir := filepath.Join(parent, "katana_response")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0644))
	// katana_response1 is occupied by a dangling symlink: os.Stat follows it
	// and reports not-exist, but the name is taken and mkdir on it fails.
	require.NoError(t, os.Symlink(filepath.Join(parent, "gone"), filepath.Join(parent, "katana_response1")))
	require.NoError(t, os.Chmod(parent, 0111))
	defer func() { _ = os.Chmod(parent, 0755) }()

	require.Equal(t, filepath.Join(parent, "katana_response2"), createDirNameNoClobber(dir))
}

func TestCreateDirNameNoClobberExhaustedNumberedVariants(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod-based permission setup is not effective on windows")
	}
	if os.Getuid() == 0 {
		t.Skip("root can list any directory")
	}
	base := t.TempDir()
	parent := filepath.Join(base, "parent")
	dir := filepath.Join(parent, "katana_response")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0644))
	for num := 1; num <= 1000; num++ {
		require.NoError(t, os.Mkdir(filepath.Join(parent, "katana_response"+strconv.Itoa(num)), 0755))
	}
	require.NoError(t, os.Chmod(parent, 0111))
	defer func() { _ = os.Chmod(parent, 0755) }()

	got := createDirNameNoClobber(dir)
	require.NotEqual(t, dir, got, "exhaustion must not fall back to the existing directory, whose responses would be truncated")
	require.True(t, strings.HasPrefix(filepath.Base(got), "katana_response"), "the fallback must stay next to the requested directory, got %s", got)
}
