package runner

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/types"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"github.com/stretchr/testify/require"
)

// A resume continues the saved crawl under the rules it was saved with. The
// threshold that decides which path positions collapse into one, and the switch
// that turns the content filter off, are two of those rules: a checkpoint taken
// with one value must not be continued with the other.
func TestResumeRefusesAChangedDeduplicationSetting(t *testing.T) {
	saved := crawlFingerprint(&types.Options{FilterSimilar: true, FilterSimilarThreshold: 10})
	current := crawlFingerprint(&types.Options{FilterSimilar: true, FilterSimilarThreshold: 50})
	require.Equal(t, []string{"-fst: 10 -> 50"}, fingerprintDiff(saved, current))

	saved = crawlFingerprint(&types.Options{DisableUniqueFilter: false})
	current = crawlFingerprint(&types.Options{DisableUniqueFilter: true})
	require.Equal(t, []string{"-duf: false -> true"}, fingerprintDiff(saved, current))

	// the same rules written twice are the same rules
	saved = crawlFingerprint(&types.Options{FilterSimilarThreshold: 10, DisableUniqueFilter: true})
	current = crawlFingerprint(&types.Options{FilterSimilarThreshold: 10, DisableUniqueFilter: true})
	require.Empty(t, fingerprintDiff(saved, current))
}

// Page content similarity is another deduplication rule, and the mode, distance,
// threshold and budget decide which repeated pages are accepted. A resume that
// changes any of them must be refused, and the -sdd alias is the same rule as
// -pcs.
func TestResumeRefusesChangedPageContentSimilarity(t *testing.T) {
	saved := crawlFingerprint(&types.Options{
		PageContentSimilar:             true,
		PageContentSimilarMode:         "simhash",
		PageContentSimilarDistance:     3,
		PageContentSimilarThresholdStr: "0.85",
		PageContentSimilarBudget:       1,
	})
	current := crawlFingerprint(&types.Options{
		SimilarityDeduplication:        true,
		PageContentSimilarMode:         "bm25",
		PageContentSimilarDistance:     5,
		PageContentSimilarThresholdStr: "0.9",
		PageContentSimilarBudget:       2,
	})
	require.Equal(t, []string{
		"-pcsd: 3 -> 5",
		"-pcsm: simhash -> bm25",
		"-pcsn: 1 -> 2",
		"-pcst: 0.85 -> 0.9",
	}, fingerprintDiff(saved, current))

	saved = crawlFingerprint(&types.Options{PageContentSimilar: true})
	current = crawlFingerprint(&types.Options{SimilarityDeduplication: true})
	require.Empty(t, fingerprintDiff(saved, current), "the -pcs and -sdd aliases are the same rule")

	current = crawlFingerprint(&types.Options{})
	require.Contains(t, fingerprintDiff(saved, current), "-pcs: true -> false")
}

// A Version 2 checkpoint written before the fingerprint recorded the redirect
// flag as -dr and before the newer options were recorded still resumes when the
// effective crawl options are unchanged.
func TestResumeAcceptsAnOlderVersion2Fingerprint(t *testing.T) {
	inFlight := mapsutil.NewSyncLockMap[string, struct{}]()
	require.NoError(t, inFlight.Set("https://a.example", struct{}{}))
	state := &RunnerState{
		Version:      resumeStateVersion,
		Engine:       "standard",
		Checkpointed: true,
		Options: map[string]string{
			"-d": "5", "-fs": "rdn", "-ns": "false",
			"-cs": "", "-cos": "", "-exclude": "",
			"-iqp": "false", "-fsu": "false", "-pc": "false",
			"-mdp": "0", "-drs": "false",
		},
		InFlightUrls: inFlight,
	}
	options := &types.Options{
		MaxDepth:                       5,
		FieldScope:                     "rdn",
		PageContentSimilarMode:         "simhash",
		PageContentSimilarDistance:     3,
		PageContentSimilarThresholdStr: "0.85",
		PageContentSimilarBudget:       1,
	}
	require.NoError(t, validateResumeState(state, "standard", "/tmp/resume.cfg", options))
	_, stillThere := inFlight.Get("https://a.example")
	require.True(t, stillThere)

	changed := *options
	changed.DisableRedirects = true
	err := validateResumeState(state, "standard", "/tmp/resume.cfg", &changed)
	require.Error(t, err)
	require.Contains(t, err.Error(), "-dr: false -> true")
}

// A save keeps the checkpoint it replaces under a backup name until the
// replacement is durable. When neither a hard link nor a copy can keep it, the
// save has to stop: replacing the checkpoint would leave nothing to put back
// if the rename then failed.
func TestSaveStateKeepsTheCheckpointWhenTheBackupCannotBeKept(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	previous := []byte(`{"InFlightUrls":{"Map":{"https://a.example":{}}}}`)
	require.NoError(t, os.WriteFile(path, previous, 0o600))

	// a directory that is not empty sits where the backup goes: it cannot be
	// removed, and neither a link nor a copy can be written over it
	backup := path + previousGenerationSuffix
	require.NoError(t, os.Mkdir(backup, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(backup, "keep"), []byte("x"), 0o600))

	r := newTestRunner(t, &plainCrawler{}, nil, "https://a.example")
	err := r.SaveState(path)
	require.Error(t, err)
	require.Contains(t, err.Error(), "previous resume file")

	after, readErr := os.ReadFile(path)
	require.NoError(t, readErr)
	require.Equal(t, previous, after, "a save that could not keep a backup replaced the checkpoint")
	require.Empty(t, tempFilesIn(t, dir), "a failed save left its temporary file behind")
}

// When the replacement cannot be made durable and the previous checkpoint
// cannot be put back either, the error has to name the file it is in: that copy
// is the only one left.
func TestSaveStateNamesTheBackupWhenTheRollbackFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resume.cfg")
	require.NoError(t, os.WriteFile(path, []byte("previous"), 0o600))

	r := newTestRunner(t, &plainCrawler{}, nil, "https://a.example")

	restore := syncDir
	syncDir = func(dir string) error {
		// the backup is gone by the time the rollback runs, so the rename that
		// would put it back cannot succeed
		_ = os.Remove(path + previousGenerationSuffix)
		return errors.New("input/output error")
	}
	t.Cleanup(func() { syncDir = restore })

	err := r.SaveState(path)
	require.Error(t, err)
	require.Contains(t, err.Error(), previousGenerationSuffix)
}
