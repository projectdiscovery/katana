//go:build unix

package runner

import (
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/types"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"github.com/stretchr/testify/require"
)

// A save that runs out of disk space part way through must not take the
// checkpoint it was replacing with it. The write is bounded with RLIMIT_FSIZE
// rather than a mock, so the failure is the one a full disk produces.
func TestSaveStateDoesNotDestroyTheCheckpointWhenTheDiskIsFull(t *testing.T) {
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
	require.Empty(t, tempFilesIn(t, dir), "a save that ran out of space left its temporary file behind")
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

	t.Run("different extension filters", func(t *testing.T) {
		current := &types.Options{MaxDepth: 5, FieldScope: "rdn", IgnoreQueryParams: true, ExtensionFilter: []string{"php"}, ExtensionsMatch: []string{"png"}, NoDefaultExtFilter: true}
		err := validateResumeState(saved, "standard", "/tmp/resume.cfg", current)
		require.Error(t, err)
		require.Contains(t, err.Error(), "-ef: (unset) -> php")
		require.Contains(t, err.Error(), "-em: (unset) -> png")
		require.Contains(t, err.Error(), "-ndef: false -> true")
	})

	t.Run("different redirects and similarity threshold", func(t *testing.T) {
		current := &types.Options{MaxDepth: 5, FieldScope: "rdn", IgnoreQueryParams: true, DisableRedirects: true, FilterSimilarThreshold: 3}
		err := validateResumeState(saved, "standard", "/tmp/resume.cfg", current)
		require.Error(t, err)
		require.Contains(t, err.Error(), "-dr: false -> true")
		require.Contains(t, err.Error(), "-fst: 0 -> 3")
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
