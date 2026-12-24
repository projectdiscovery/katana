package runner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A checkpoint written by a headless run carries no crawl state, but it lists
// the seeds that had not finished. A resume of it crawls those seeds again, as
// it did before the format was versioned, rather than refusing and sending the
// user back to crawl every seed of the list.
func TestResumeContinuesTheUnfinishedSeedsOfAHeadlessCrawl(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	if err := os.WriteFile(path, []byte(`{"Version":2,"Engine":"headless","Checkpointed":false,"InFlightUrls":{"Map":{"https://a.example":{}}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	state, err := readResumeState(path)
	require.NoError(t, err)
	require.NoError(t, validateResumeState(state, "headless", path, nil), "a headless checkpoint with unfinished seeds was refused")
	require.Equal(t, []string{"https://a.example"}, mapsKeys(state))
}

func mapsKeys(state *RunnerState) []string {
	var keys []string
	for key := range state.InFlightUrls.GetAll() {
		keys = append(keys, key)
	}
	return keys
}
