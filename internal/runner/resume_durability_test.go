package runner

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/types"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"github.com/stretchr/testify/require"
)

// plainCrawler is an engine that cannot describe where its crawl stopped.
type plainCrawler struct{}

func (c *plainCrawler) Crawl(string) error { return nil }
func (c *plainCrawler) Close() error       { return nil }

func newTestRunner(t *testing.T, crawler interface {
	Crawl(string) error
	Close() error
}, options *types.Options, seed string) *Runner {
	t.Helper()
	inFlight := mapsutil.NewSyncLockMap[string, struct{}]()
	require.NoError(t, inFlight.Set(seed, struct{}{}))
	return &Runner{
		state:   &RunnerState{InFlightUrls: inFlight},
		crawler: crawler,
		options: options,
	}
}

func tempFilesIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var temps []string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".katana-resume-") {
			temps = append(temps, entry.Name())
		}
	}
	return temps
}

// A save that cannot be completed leaves the checkpoint it was replacing as it
// was: the crawl that stopped still has the state of the previous save, and no
// half-written file takes its place.
func TestSaveStateKeepsThePreviousCheckpointWhenTheFlushFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	previous := []byte(`{"InFlightUrls":{"Map":{"https://a.example":{}}}}`)
	require.NoError(t, os.WriteFile(path, previous, 0o600))

	r := newTestRunner(t, &plainCrawler{}, nil, "https://a.example")

	restore := syncFile
	syncFile = func(*os.File) error { return errors.New("no space left on device") }
	t.Cleanup(func() { syncFile = restore })

	err := r.SaveState(path)
	require.Error(t, err)
	require.Contains(t, err.Error(), "resume file")

	after, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	require.Equal(t, previous, after, "a failed save replaced the checkpoint")
	require.Empty(t, tempFilesIn(t, dir), "a failed save left its temporary file behind")
}

// A save that succeeds replaces the checkpoint and leaves nothing else in the
// directory, so a crash cannot leave a partial file next to a good one.
func TestSaveStateReplacesTheCheckpointWithoutLeftovers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.WriteFile(path, []byte("stale"), 0o600))

	r := newTestRunner(t, &plainCrawler{}, nil, "https://a.example")
	require.NoError(t, r.SaveState(path))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	state := &RunnerState{}
	require.NoError(t, json.Unmarshal(data, state), "the saved file is not a checkpoint: %s", data)
	require.Equal(t, resumeStateVersion, state.Version)
	require.Equal(t, []string{"https://a.example"}, mapsutil.GetKeys(state.InFlightUrls.GetAll()))
	require.Empty(t, tempFilesIn(t, dir))
}

// The file records which engine wrote it and whether that engine could describe
// where its crawl stopped, because that is what decides whether a resume can
// continue it.
func TestSaveStateRecordsTheEngineAndWhetherItCanCheckpoint(t *testing.T) {
	t.Run("engine that can checkpoint", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "resume.cfg")
		r := newTestRunner(t, &momentCrawler{seed: "https://a.example"}, &types.Options{}, "https://a.example")
		require.NoError(t, r.SaveState(path))

		state, err := readResumeState(path)
		require.NoError(t, err)
		require.Equal(t, resumeStateVersion, state.Version)
		require.Equal(t, "standard", state.Engine)
		require.True(t, state.Checkpointed)
		require.Contains(t, state.Seeds, "https://a.example")
	})

	t.Run("engine that cannot checkpoint", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "resume.cfg")
		r := newTestRunner(t, &plainCrawler{}, &types.Options{Headless: true}, "https://a.example")
		require.NoError(t, r.SaveState(path))

		state, err := readResumeState(path)
		require.NoError(t, err)
		require.Equal(t, "headless", state.Engine)
		require.False(t, state.Checkpointed)
		require.Empty(t, state.Seeds)
	})
}

// A crawl that could not save where it stopped is resumed from its list of
// unfinished seeds, whatever engine or options the resume uses: the file holds
// no crawl state those could conflict with.
func TestResumeAcceptsACheckpointWithoutCrawlState(t *testing.T) {
	state := &RunnerState{
		Version:      resumeStateVersion,
		Engine:       "headless",
		Checkpointed: false,
		Options:      crawlFingerprint(&types.Options{MaxDepth: 5}),
		InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}](),
	}
	require.NoError(t, validateResumeState(state, "headless", "/tmp/resume.cfg", nil))
	require.NoError(t, validateResumeState(state, "headless", "/tmp/resume.cfg", &types.Options{MaxDepth: 3}))
}

// A checkpoint of one engine cannot be applied by another: the saved state of a
// browser crawl is not the saved state of an HTTP crawl.
func TestResumeRefusesACheckpointFromAnotherEngine(t *testing.T) {
	state := &RunnerState{
		Version:      resumeStateVersion,
		Engine:       "headless",
		Checkpointed: true,
		InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}](),
	}
	err := validateResumeState(state, "standard", "/tmp/resume.cfg", nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "headless")
	require.Contains(t, err.Error(), "standard")

	require.NoError(t, validateResumeState(state, "headless", "/tmp/resume.cfg", nil))
}

// A file from before the crawl state existed is still usable: it carries the
// seeds that were in flight, and those are crawled from the start.
func TestResumeAcceptsALegacyCheckpoint(t *testing.T) {
	state := &RunnerState{InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}]()}
	require.NoError(t, validateResumeState(state, "standard", "/tmp/resume.cfg", nil))
}

// A format this build does not know is refused rather than guessed at.
func TestResumeRefusesANewerFormat(t *testing.T) {
	state := &RunnerState{Version: resumeStateVersion + 1, InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}]()}
	err := validateResumeState(state, "standard", "/tmp/resume.cfg", nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "newer katana")
}

// A checkpoint written before POST dedupe keys carried their method (format
// 2) holds bare "url:body" visited keys, which cannot be told apart from a
// GET URL with a colon in its path. Resuming one drops the visited keys, so
// no unfinished request is skipped on a guess, and keeps the pending
// requests, which record their method. A current-format checkpoint keeps its
// visited keys.
func TestResumeDropsVisitedKeysFromBeforeThePostKeyPrefix(t *testing.T) {
	legacy := &RunnerState{
		Version:      2,
		Engine:       "standard",
		Checkpointed: true,
		InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}](),
		Visited:      []string{"https://example.com/search:q=katana"},
		Seeds: map[string]*common.SeedState{
			"https://example.com": {
				Visited: []string{"https://example.com/search:q=katana", "https://example.com/"},
				Pending: []common.RequestState{{Method: "POST", URL: "https://example.com/search", Body: "q=katana"}},
			},
		},
	}
	require.NoError(t, validateResumeState(legacy, "standard", "/tmp/resume.cfg", nil))
	require.Empty(t, legacy.Visited)
	require.Empty(t, legacy.Seeds["https://example.com"].Visited)
	require.Len(t, legacy.Seeds["https://example.com"].Pending, 1, "the pending POST is kept")
	require.Equal(t, "POST", legacy.Seeds["https://example.com"].Pending[0].Method)
	require.Equal(t, "q=katana", legacy.Seeds["https://example.com"].Pending[0].Body)

	current := &RunnerState{
		Version:      resumeStateVersion,
		Engine:       "standard",
		Checkpointed: true,
		InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}](),
		Visited:      []string{"POST https://example.com/search:q=katana"},
		Seeds: map[string]*common.SeedState{
			"https://example.com": {Visited: []string{"POST https://example.com/search:q=katana"}},
		},
	}
	require.NoError(t, validateResumeState(current, "standard", "/tmp/resume.cfg", nil))
	require.Equal(t, []string{"POST https://example.com/search:q=katana"}, current.Visited)
	require.Equal(t, []string{"POST https://example.com/search:q=katana"}, current.Seeds["https://example.com"].Visited)
}

// A file that a save killed mid-write left truncated is named with its size, so
// the user can tell a damaged checkpoint from a missing one.
func TestResumeNamesATruncatedCheckpoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"Version":2,"Seeds":{"https://a.exa`), 0o600))

	_, err := readResumeState(path)
	require.Error(t, err)
	// errkit prints the message as a quoted value, which doubles each
	// backslash of a Windows path
	quoted := strconv.Quote(path)
	require.Contains(t, err.Error(), quoted[1:len(quoted)-1])
	require.Contains(t, err.Error(), "not a valid checkpoint")
}

// A checkpoint with no in-flight seeds is a file that describes nothing.
func TestResumeNamesACheckpointWithoutInFlightURLs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"Version":2}`), 0o600))

	_, err := readResumeState(path)
	require.Error(t, err)
	require.Contains(t, err.Error(), "in-flight")
}

// The seed states a resumed crawl is handed are the ones the file described.
func TestResumeHandsTheSavedSeedStatesToTheEngine(t *testing.T) {
	state := &RunnerState{
		Version:      resumeStateVersion,
		Engine:       "standard",
		Checkpointed: true,
		InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}](),
		Seeds: map[string]*common.SeedState{
			"https://a.example": {Pending: []common.RequestState{{Method: "GET", URL: "https://a.example/x"}}},
		},
	}
	require.NoError(t, validateResumeState(state, "standard", "/tmp/resume.cfg", nil))
	require.Contains(t, state.Seeds, "https://a.example")
}

// The same regex written twice is one rule, so a resume that repeats a flag is
// not continuing a different crawl.
func TestResumeComparesRepeatedScopeValuesAsOneRule(t *testing.T) {
	saved := crawlFingerprint(&types.Options{MaxDepth: 1, Scope: []string{"a"}, Exclude: []string{"cdn"}})
	current := crawlFingerprint(&types.Options{MaxDepth: 1, Scope: []string{"a", "a"}, Exclude: []string{"cdn", "cdn"}})
	require.Empty(t, fingerprintDiff(saved, current))
}

// A save that cannot make the replacement durable puts the previous checkpoint
// back, so the guarantee holds for the whole save and not only up to the rename.
func TestSaveStateKeepsThePreviousCheckpointWhenTheDirectoryFlushFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	previous := []byte(`{"Version":2,"Engine":"standard","Checkpointed":true,"InFlightUrls":{"Map":{"https://a.example":{}}}}`)
	require.NoError(t, os.WriteFile(path, previous, 0o600))

	r := newTestRunner(t, &plainCrawler{}, nil, "https://a.example")

	restore := syncDir
	syncDir = func(string) error { return errors.New("input/output error") }
	t.Cleanup(func() { syncDir = restore })

	err := r.SaveState(path)
	require.Error(t, err)

	after, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	require.Equal(t, previous, after, "a save that could not flush the directory left the new state in place")
	require.Empty(t, tempFilesIn(t, dir))
	_, backupErr := os.Stat(path + previousGenerationSuffix)
	require.True(t, os.IsNotExist(backupErr), "the backup generation was left behind")
}

// The engine and the depth a resume compares are the ones the crawl will use,
// not the raw flags: -interactive turns on the headless engine during
// validation, and a checkpoint from a standard crawl cannot be continued there.
func TestNewValidatesTheResumeAfterNormalizingOptions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	state := &RunnerState{
		Version:      resumeStateVersion,
		Engine:       "standard",
		Checkpointed: true,
		Options:      crawlFingerprint(&types.Options{MaxDepth: 3}),
		InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}](),
	}
	require.NoError(t, state.InFlightUrls.Set("https://a.example", struct{}{}))
	data, err := json.Marshal(state)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))

	options := &types.Options{Resume: path, Interactive: true, InteractionDepth: 1, MaxDepth: 3, DisableUpdateCheck: true}
	r, err := New(options)
	require.Error(t, err, "a standard checkpoint was accepted by a run that validation turns headless")
	require.Contains(t, err.Error(), "headless")
	require.Contains(t, err.Error(), "standard")
	if r != nil {
		_ = r.Close()
	}
}
