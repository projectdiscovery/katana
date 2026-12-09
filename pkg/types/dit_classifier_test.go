package types

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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

// roundTripFunc serves dit.Download without the network.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// fakeModelDownload replaces the transport dit.Download uses and returns a
// pointer to the number of downloads served. Restored on cleanup.
func fakeModelDownload(t *testing.T, before func()) *int {
	t.Helper()
	calls := new(int)
	old := http.DefaultClient.Transport
	http.DefaultClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		*calls++
		if before != nil {
			before()
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("{}")),
			Header:     make(http.Header),
		}, nil
	})
	t.Cleanup(func() { http.DefaultClient.Transport = old })
	return calls
}

// Another process may be midway through writing the shared cache, which dit
// does in place. Recovering must not delete that file out from under it: on
// Unix the writer would load a missing path, on Windows the delete fails and
// the retries re-read the partial file.
func TestNewDitClassifierDoesNotDeleteSharedCacheWhileRecovering(t *testing.T) {
	dir := filepath.Join(setModelHome(t), ".dit")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	shared := filepath.Join(dir, "model.json")
	partial := []byte(`{"form_model": `)
	require.NoError(t, os.WriteFile(shared, partial, 0o644))

	calls := fakeModelDownload(t, func() {
		got, err := os.ReadFile(shared)
		require.NoError(t, err, "the shared cache must still exist while the download runs")
		require.Equal(t, partial, got, "the shared cache must not be touched before the new model is ready")
	})

	classifier, err := newDitClassifier()
	require.NoError(t, err)
	require.NotNil(t, classifier)
	require.Equal(t, 1, *calls, "one download recovers the cache")

	after, err := os.ReadFile(shared)
	require.NoError(t, err)
	require.Equal(t, []byte("{}"), after, "the cache is replaced by the complete model once it is ready")

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "no temp files are left next to the cache")
}

// With no model on disk, the first download lands in the shared cache and no
// temp file is left behind.
func TestNewDitClassifierFirstDownloadLeavesNoTempFiles(t *testing.T) {
	dir := filepath.Join(setModelHome(t), ".dit")
	work := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(work, "go.mod"), []byte("module probe\n"), 0o644))
	t.Chdir(work)
	calls := fakeModelDownload(t, nil)

	classifier, err := newDitClassifier()
	require.NoError(t, err)
	require.NotNil(t, classifier)
	require.Equal(t, 1, *calls)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "model.json", entries[0].Name())
}
