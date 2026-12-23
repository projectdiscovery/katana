package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// A checkpoint written by a headless run carries no crawl state. Resuming it
// has to fail rather than start every seed over.
func TestNewRefusesHeadlessResume(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	if err := os.WriteFile(path, []byte(`{"Version":2,"Engine":"headless","Checkpointed":false,"InFlightUrls":{"Map":{"https://a.example":{}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	options := &types.Options{Resume: path, Headless: true, DisableUpdateCheck: true, MaxDepth: 3}
	r, err := New(options)
	require.Error(t, err, "resume of a checkpoint without crawl state was accepted; every seed would start over")
	require.Contains(t, err.Error(), "start over")
	if r != nil {
		_ = r.Close()
	}
}
