package types

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/happyhackingspace/dit"
	"github.com/stretchr/testify/require"
)

// setModelHome points the dit model cache (~/.dit) at a temp dir.
func setModelHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home) // Windows
	return home
}

// A truncated model.json in the shared cache poisons plain dit.New: it
// loads the cache as-is and never re-downloads. newDitClassifier drops the
// bad file and recovers with a fresh download.
func TestNewDitClassifierRecoversFromTruncatedCache(t *testing.T) {
	dir := filepath.Join(setModelHome(t), ".dit")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "model.json"), []byte{}, 0o644))

	_, err := dit.New()
	require.Error(t, err, "a truncated cache must keep breaking plain dit.New")

	classifier, err := newDitClassifier()
	require.NoError(t, err)
	require.NotNil(t, classifier)

	info, err := os.Stat(filepath.Join(dir, "model.json"))
	require.NoError(t, err)
	require.Positive(t, info.Size(), "the recovered cache must hold the real model")
}

// A valid cached model is reused as-is, never removed or re-downloaded.
// The fixture is a minimal loadable model, so the test needs no network.
func TestNewDitClassifierKeepsValidCache(t *testing.T) {
	dir := filepath.Join(setModelHome(t), ".dit")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "model.json"), []byte("{}"), 0o644))
	before, err := os.ReadFile(filepath.Join(dir, "model.json"))
	require.NoError(t, err)

	classifier, err := newDitClassifier()
	require.NoError(t, err)
	require.NotNil(t, classifier)

	after, err := os.ReadFile(filepath.Join(dir, "model.json"))
	require.NoError(t, err)
	require.Equal(t, before, after)
}

// A local model.json (current dir walk-up) shadows the shared cache in
// FindModel. When that local file is malformed, dit.New fails on it and
// retrying re-selects it, so the wrapper must report the error without
// touching a valid shared cache and without burning the retry sleeps.
func TestNewDitClassifierKeepsSharedCacheWhenLocalModelFails(t *testing.T) {
	dir := filepath.Join(setModelHome(t), ".dit")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	shared := filepath.Join(dir, "model.json")
	require.NoError(t, os.WriteFile(shared, []byte("{}"), 0o644))

	work := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(work, "go.mod"), []byte("module probe\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(work, "model.json"), []byte{}, 0o644))
	t.Chdir(work)

	_, err := newDitClassifier()
	require.Error(t, err, "a malformed local model.json can never load")

	after, statErr := os.ReadFile(shared)
	require.NoError(t, statErr, "the shared cache is not the file that failed and must survive")
	require.Equal(t, []byte("{}"), after)
}
