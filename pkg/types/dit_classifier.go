package types

import (
	"os"
	"path/filepath"

	"github.com/happyhackingspace/dit"
)

// newDitClassifier loads the dit classifier, working around the shared
// on-disk model cache. dit.New loads a cached model.json as-is and never
// re-downloads it, and dit.Download writes the cache in place, so a
// truncated file (an interrupted download, or another process that is still
// downloading) makes dit.New fail on every later run on the machine.
//
// The wrapper never deletes the shared cache. A failed load downloads a
// fresh copy into a private temp file next to it, loads that, and renames it
// over the cache. A process that is still writing the cache keeps its own
// file, and this process never reads a partial one.
func newDitClassifier() (*dit.Classifier, error) {
	classifier, err := dit.New()
	if err == nil {
		return classifier, nil
	}
	dir := dit.ModelDir()
	if dir == "" {
		return nil, err
	}
	// FindModel's walk-up lets a local model.json shadow the cache. When
	// that local file is the one that failed, a download cannot fix it.
	shared := filepath.Join(dir, "model.json")
	if selected, findErr := dit.FindModel("model.json"); findErr == nil && selected != shared {
		return nil, err
	}
	if mkdirErr := os.MkdirAll(dir, 0o755); mkdirErr != nil {
		return nil, err
	}
	tmp, tmpErr := os.CreateTemp(dir, "model-*.json")
	if tmpErr != nil {
		return nil, err
	}
	_ = tmp.Close()
	defer func() { _ = os.Remove(tmp.Name()) }()

	if dlErr := dit.Download(tmp.Name()); dlErr != nil {
		return nil, dlErr
	}
	classifier, loadErr := dit.Load(tmp.Name())
	if loadErr != nil {
		return nil, loadErr
	}
	// Best effort: the rename fails on Windows while another process has the
	// cache open. The classifier is already loaded from the private copy.
	_ = os.Rename(tmp.Name(), shared)
	return classifier, nil
}
