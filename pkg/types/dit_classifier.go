package types

import (
	"os"
	"path/filepath"
	"time"

	"github.com/happyhackingspace/dit"
)

// newDitClassifier loads the dit classifier, working around the shared
// on-disk model cache. dit.New loads a cached model.json as-is and never
// re-downloads it, so a truncated download poisons every later run on the
// machine, and parallel processes (separate `go test` package binaries, or
// a test run next to a live crawl) race on the same cache path: one
// truncates the file while another reads it. A failed load drops the
// cached file so the next attempt fetches a fresh copy.
func newDitClassifier() (*dit.Classifier, error) {
	for attempt := 0; ; attempt++ {
		classifier, err := dit.New()
		if err == nil || attempt == 2 {
			return classifier, err
		}
		// Evict only when the shared cache is the file that failed.
		// FindModel's walk-up lets a local model.json shadow the cache, so
		// a malformed local file fails every attempt while the deletion
		// would hit a valid cached copy instead.
		shared := ""
		if dir := dit.ModelDir(); dir != "" {
			shared = filepath.Join(dir, "model.json")
		}
		selected, findErr := dit.FindModel("model.json")
		switch {
		case findErr != nil:
			// Nothing on disk: dit.New went the download path into the
			// shared cache, so a failed load there is worth evicting.
			if shared != "" {
				_ = os.Remove(shared)
			}
		case shared != "" && selected == shared:
			_ = os.Remove(shared)
		default:
			// A local model.json failed; the retries would re-select it.
			return nil, err
		}
		time.Sleep(time.Duration(attempt+1) * time.Second)
	}
}
