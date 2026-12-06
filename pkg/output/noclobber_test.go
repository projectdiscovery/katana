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

	got, err := createDirNameNoClobber(dir)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(base, "katana_response2"), got)
	require.DirExists(t, got, "the returned directory must be reserved, not just named")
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

	// an execute-only parent can neither be listed nor take a new entry,
	// so no sibling can be reserved; refuse loudly rather than clobber
	// the responses the requested directory holds
	_, err := createDirNameNoClobber(dir)
	require.Error(t, err)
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

	// neither the parent nor its entries can be inspected, so nothing can
	// be reserved; refuse loudly rather than clobbering the responses the
	// requested directory holds
	_, err := createDirNameNoClobber(dir)
	require.Error(t, err)
}

func TestCreateDirNameNoClobberDanglingSymlinkCandidate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation needs privileges on windows")
	}
	base := t.TempDir()
	parent := filepath.Join(base, "parent")
	dir := filepath.Join(parent, "katana_response")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0644))
	// katana_response1 is occupied by a dangling symlink: os.Stat follows it
	// and reports not-exist, but the name is taken and mkdir on it fails.
	require.NoError(t, os.Symlink(filepath.Join(parent, "gone"), filepath.Join(parent, "katana_response1")))

	// the symlink is not a directory, so the parent scan skips it, but the
	// name is taken: the reservation mkdir fails with EEXIST and the next
	// number is reserved
	got, err := createDirNameNoClobber(dir)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(parent, "katana_response2"), got)
	require.DirExists(t, got)
}

func TestCreateDirNameNoClobberExhaustedNumberedVariants(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Join(base, "parent")
	dir := filepath.Join(parent, "katana_response")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0644))
	for num := 1; num <= 1000; num++ {
		require.NoError(t, os.Mkdir(filepath.Join(parent, "katana_response"+strconv.Itoa(num)), 0755))
	}

	got, err := createDirNameNoClobber(dir)
	require.NoError(t, err)
	require.NotEqual(t, dir, got, "exhaustion must not fall back to the existing directory, whose responses would be truncated")
	require.True(t, strings.HasPrefix(filepath.Base(got), "katana_response"), "the fallback must stay next to the requested directory, got %s", got)
	require.DirExists(t, got, "the fallback directory must be reserved, not just named")
}

func TestCreateDirNameNoClobberConcurrentReservation(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "katana_response")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0644))

	const runs = 16
	dirs := make(chan string, runs)
	errs := make(chan error, runs)
	for i := 0; i < runs; i++ {
		go func() {
			got, err := createDirNameNoClobber(dir)
			dirs <- got
			errs <- err
		}()
	}
	seen := map[string]bool{}
	for i := 0; i < runs; i++ {
		require.NoError(t, <-errs)
		got := <-dirs
		require.False(t, seen[got], "two concurrent runs were handed the same directory %s", got)
		seen[got] = true
		require.DirExists(t, got)
	}
}

func TestCreateDirNameNoClobberTimestampCollisionKeepsEarlierResponse(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod-based permission setup is not effective on windows")
	}
	if os.Getuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	base := t.TempDir()
	parent := filepath.Join(base, "parent")
	dir := filepath.Join(parent, "katana_response")
	require.NoError(t, os.MkdirAll(dir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0644))
	for num := 1; num <= 1000; num++ {
		require.NoError(t, os.Mkdir(filepath.Join(parent, "katana_response"+strconv.Itoa(num)), 0755))
	}
	// The first timestamp name the fallback tries is taken by an earlier
	// run's responses.
	const earlier = "earlier response"
	colliding := filepath.Join(parent, "katana_response-1000")
	require.NoError(t, os.MkdirAll(colliding, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(colliding, "response.txt"), []byte(earlier), 0644))
	// A write-execute parent cannot be listed, so the fallback runs, but it
	// can still take new entries.
	require.NoError(t, os.Chmod(parent, 0300))
	defer func() { _ = os.Chmod(parent, 0755) }()

	nanos := []int64{1000, 1001}
	calls := 0
	old := unixNanoNow
	unixNanoNow = func() int64 {
		n := nanos[calls]
		if calls < len(nanos)-1 {
			calls++
		}
		return n
	}
	defer func() { unixNanoNow = old }()

	got, err := createDirNameNoClobber(dir)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(parent, "katana_response-1001"), got, "a taken timestamp name must be skipped, not reused")
	require.DirExists(t, got)
	content, err := os.ReadFile(filepath.Join(colliding, "response.txt"))
	require.NoError(t, err)
	require.Equal(t, earlier, string(content), "the earlier run's response must stay unchanged")
}
