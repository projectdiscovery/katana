package runner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/types"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"github.com/stretchr/testify/require"
)

func TestRunnerStateReadsResumeFilesWithoutSeeds(t *testing.T) {
	// the format written before the crawl state was added
	old := `{"InFlightUrls":{"ReadOnly":{},"Map":{"https://a.example":{}}}}`
	state := &RunnerState{}
	require.NoError(t, json.Unmarshal([]byte(old), state))
	require.Equal(t, []string{"https://a.example"}, mapsutil.GetKeys(state.InFlightUrls.GetAll()))
	require.Empty(t, state.Seeds)
}

func TestRunnerStateRoundTripKeepsSeedStates(t *testing.T) {
	state := &RunnerState{
		InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}](),
		Seeds: map[string]*common.SeedState{
			"https://a.example": {
				Pending: []common.RequestState{{Method: "GET", URL: "https://a.example/x", Depth: 2, Tag: "a", Attribute: "href"}},
				Visited: []string{"https://a.example/x", "https://a.example/y"},
			},
		},
	}
	require.NoError(t, state.InFlightUrls.Set("https://a.example", struct{}{}))

	data, err := json.Marshal(state)
	require.NoError(t, err)
	got := &RunnerState{}
	require.NoError(t, json.Unmarshal(data, got))
	require.Equal(t, state.Seeds, got.Seeds)
}

func TestSaveStateWritesAnOwnerOnlyFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not enforced on windows")
	}
	state := &RunnerState{InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}]()}
	r := &Runner{state: state}
	for name, existing := range map[string]bool{"new file": false, "existing wider file": true} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "resume.cfg")
			if existing {
				require.NoError(t, os.WriteFile(path, []byte("old"), 0o644))
				require.NoError(t, os.Chmod(path, 0o644))
			}
			require.NoError(t, r.SaveState(path))
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		})
	}
}

func TestRunnerStateRoundTripKeepsFinishedVisited(t *testing.T) {
	state := &RunnerState{
		InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}](),
		Visited:      []string{"https://a.example/x"},
	}
	data, err := json.Marshal(state)
	require.NoError(t, err)
	got := &RunnerState{}
	require.NoError(t, json.Unmarshal(data, got))
	require.Equal(t, state.Visited, got.Visited)
}

// A resumed run shares one unique filter across every seed, so a seed that is
// still running must not fetch a URL a not-yet-started seed had completed.
func TestResumeTreatsEverySavedSeedVisitedAsSeen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")
	state := &RunnerState{
		Version:      resumeStateVersion,
		Engine:       "standard",
		Checkpointed: true,
		InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}](),
		Seeds: map[string]*common.SeedState{
			"https://a.example": {Visited: []string{"https://a.example/from-a"}},
			"https://b.example": {Visited: []string{"https://b.example/from-b"}},
		},
	}
	require.NoError(t, state.InFlightUrls.Set("https://a.example", struct{}{}))
	require.NoError(t, state.InFlightUrls.Set("https://b.example", struct{}{}))
	data, err := json.Marshal(state)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))

	r, err := New(&types.Options{Resume: path, DisableUpdateCheck: true, Silent: true, MaxDepth: 2})
	require.NoError(t, err)
	require.NotNil(t, r)
	t.Cleanup(func() { _ = r.Close() })

	require.False(t, r.crawlerOptions.UniqueFilter.UniqueURL("https://b.example/from-b"),
		"a URL saved as visited by another seed is already seen")

	// Seen is not completed: the seed's own state carries its pending requests,
	// so its keys must not enter the completed set, which would skip a URL whose
	// request is gone when the seed drops out of the saved state.
	cp, ok := r.crawler.(checkpointer)
	require.True(t, ok)
	require.NotContains(t, cp.FinishedVisited(), "https://b.example/from-b",
		"a saved seed's key is not a completed URL")
}

// A resume file can carry a null seed entry, which is a valid JSON null.
func TestResumeToleratesNilSeedState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume.cfg")
	data := `{"InFlightUrls":{"ReadOnly":{},"Map":{"https://a.example":{}}},"Seeds":{"https://a.example":null}}`
	require.NoError(t, os.WriteFile(path, []byte(data), 0o600))

	r, err := New(&types.Options{Resume: path, DisableUpdateCheck: true, Silent: true, MaxDepth: 2})
	require.NoError(t, err)
	require.NotNil(t, r)
	t.Cleanup(func() { _ = r.Close() })
}
