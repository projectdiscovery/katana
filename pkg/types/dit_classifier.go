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
		// Only the shared cache is ever removed, and only when it resolves:
		// an empty ModelDir would turn the join into "./model.json".
		if dir := dit.ModelDir(); dir != "" {
			_ = os.Remove(filepath.Join(dir, "model.json"))
		}
		time.Sleep(time.Duration(attempt+1) * time.Second)
	}
}
