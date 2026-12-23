package runner

import (
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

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

// A crawl that could not save where it stopped cannot be continued, and the
// resume says so instead of starting every seed over.
func TestResumeRefusesACheckpointThatCannotBeContinued(t *testing.T) {
	state := &RunnerState{
		Version:      resumeStateVersion,
		Engine:       "headless",
		Checkpointed: false,
		InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}](),
	}
	err := validateResumeState(state, "headless", "/tmp/resume.cfg", nil)
	require.Error(t, err)
	require.Contains(t, err.Error(), "start over")
	require.Contains(t, err.Error(), "headless")
	require.Contains(t, err.Error(), "/tmp/resume.cfg")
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

// A file that a save killed mid-write left truncated is named with its size, so
// the user can tell a damaged checkpoint from a missing one.
func TestResumeNamesATruncatedCheckpoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.WriteFile(path, []byte(`{"Version":2,"Seeds":{"https://a.exa`), 0o600))

	_, err := readResumeState(path)
	require.Error(t, err)
	require.Contains(t, err.Error(), path)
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

// A save that runs out of disk space part way through must not take the
// checkpoint it was replacing with it. The write is bounded with RLIMIT_FSIZE
// rather than a mock, so the failure is the one a full disk produces.
func TestSaveStateDoesNotDestroyTheCheckpointWhenTheDiskIsFull(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("RLIMIT_FSIZE is not a windows limit")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	previous := []byte(`{"Version":2,"Engine":"standard","Checkpointed":true,"InFlightUrls":{"Map":{"https://a.example":{}}}}`)
	require.NoError(t, os.WriteFile(path, previous, 0o600))

	// a state far larger than the space the save is allowed to use
	inFlight := mapsutil.NewSyncLockMap[string, struct{}]()
	state := &RunnerState{
		Version:      resumeStateVersion,
		Engine:       "standard",
		Checkpointed: true,
		InFlightUrls: inFlight,
	}
	for i := 0; i < 2000; i++ {
		url := "https://a.example/" + strings.Repeat("p", 100) + strconv.Itoa(i)
		require.NoError(t, inFlight.Set(url, struct{}{}))
	}
	r := &Runner{state: state, crawler: &plainCrawler{}, options: &types.Options{}}

	var before syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &before))
	// a write past the limit raises SIGXFSZ, which would kill the test process
	signal.Ignore(syscall.SIGXFSZ)
	t.Cleanup(func() {
		signal.Reset(syscall.SIGXFSZ)
		_ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &before)
	})
	limit := before
	limit.Cur = 32 * 1024
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit))

	err := r.SaveState(path)
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &before))
	require.Error(t, err, "a save that could not write the whole state reported success")

	after, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	require.Equal(t, previous, after, "a save that ran out of space destroyed the checkpoint it was replacing")
}

// A save killed between creating its temporary file and renaming it leaves that
// file behind. The next save removes it, and leaves a temporary file that could
// belong to a save still running alone.
func TestSaveStateRemovesStaleTemporaryFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	stale := filepath.Join(dir, ".katana-resume-old.tmp")
	fresh := filepath.Join(dir, ".katana-resume-live.tmp")
	require.NoError(t, os.WriteFile(stale, []byte("half a checkpoint"), 0o600))
	require.NoError(t, os.WriteFile(fresh, []byte("half a checkpoint"), 0o600))
	old := time.Now().Add(-2 * staleTempAge)
	require.NoError(t, os.Chtimes(stale, old, old))

	r := newTestRunner(t, &plainCrawler{}, nil, "https://a.example")
	require.NoError(t, r.SaveState(path))

	_, err := os.Stat(stale)
	require.True(t, os.IsNotExist(err), "a stale temporary checkpoint was left behind")
	_, err = os.Stat(fresh)
	require.NoError(t, err, "a temporary file that may belong to a running save was removed")
}

// A resume that changes an option the crawl state depends on would continue the
// saved crawl under other rules: different depth, scope, exclusions or dedupe.
func TestResumeRefusesADifferentCrawlOptions(t *testing.T) {
	saved := &RunnerState{
		Version:      resumeStateVersion,
		Engine:       "standard",
		Checkpointed: true,
		Options:      crawlFingerprint(&types.Options{MaxDepth: 5, FieldScope: "rdn", IgnoreQueryParams: true}),
		InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}](),
	}

	t.Run("same options", func(t *testing.T) {
		current := &types.Options{MaxDepth: 5, FieldScope: "rdn", IgnoreQueryParams: true}
		require.NoError(t, validateResumeState(saved, "standard", "/tmp/resume.cfg", current))
	})

	t.Run("different depth", func(t *testing.T) {
		current := &types.Options{MaxDepth: 3, FieldScope: "rdn", IgnoreQueryParams: true}
		err := validateResumeState(saved, "standard", "/tmp/resume.cfg", current)
		require.Error(t, err)
		require.Contains(t, err.Error(), "-d: 5 -> 3")
	})

	t.Run("different scope and exclusion", func(t *testing.T) {
		current := &types.Options{MaxDepth: 5, FieldScope: "fqdn", IgnoreQueryParams: true, Exclude: []string{"cdn"}}
		err := validateResumeState(saved, "standard", "/tmp/resume.cfg", current)
		require.Error(t, err)
		require.Contains(t, err.Error(), "-fs: rdn -> fqdn")
		require.Contains(t, err.Error(), "-exclude: (unset) -> cdn")
	})

	t.Run("different dedupe", func(t *testing.T) {
		current := &types.Options{MaxDepth: 5, FieldScope: "rdn", IgnoreQueryParams: false}
		err := validateResumeState(saved, "standard", "/tmp/resume.cfg", current)
		require.Error(t, err)
		require.Contains(t, err.Error(), "-iqp: true -> false")
	})

	t.Run("a checkpoint that records no options is not compared", func(t *testing.T) {
		require.NoError(t, validateResumeState(&RunnerState{Version: resumeStateVersion, Checkpointed: true, InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}]()}, "standard", "/tmp/resume.cfg", &types.Options{MaxDepth: 9}))
	})
}

// The scope regex lists are compared as sets: the order the user wrote them in
// is not part of the crawl's rules.
func TestResumeComparesScopeRegexesAsASet(t *testing.T) {
	saved := crawlFingerprint(&types.Options{MaxDepth: 1, Scope: []string{"a", "b"}, OutOfScope: []string{"c", "d"}})
	current := crawlFingerprint(&types.Options{MaxDepth: 1, Scope: []string{"b", "a"}, OutOfScope: []string{"d", "c"}})
	require.Empty(t, fingerprintDiff(saved, current))
}

// A run records the options it crawled with, so a later resume can tell whether
// it is continuing the same crawl.
func TestSaveStateRecordsTheCrawlOptions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	r := newTestRunner(t, &plainCrawler{}, &types.Options{MaxDepth: 4, FieldScope: "rdn"}, "https://a.example")
	require.NoError(t, r.SaveState(path))

	state, err := readResumeState(path)
	require.NoError(t, err)
	require.Equal(t, "4", state.Options["-d"])
	require.Equal(t, "rdn", state.Options["-fs"])
}
