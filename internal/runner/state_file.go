package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/utils/errkit"
)

// resumeStateVersion is the format of the resume file this build writes.
//
// Version 3 is version 2 with POST dedupe keys carrying their method, like
// PUT, PATCH and DELETE already did. Before that a POST keyed as the bare
// "url:body", which is also the key of a GET whose URL ends in ":body", so the
// visited keys in an older file cannot say which of the two they were: a
// resume drops them rather than guess (see validateResumeState).
//
// Version 2 records which engine wrote the file and whether that engine could
// describe where its crawl stopped. A version 0 file predates the crawl state:
// it carries the seeds that were in flight and nothing else, so a resume of one
// starts every seed over. Those files are still read, because a crawl that was
// interrupted before this change can still be restarted from its seed list.
const resumeStateVersion = 3

// resumeTempPattern names the file a save is written to before it replaces the
// checkpoint. It stays in the checkpoint's directory so the rename is atomic.
const resumeTempPattern = ".katana-resume-*.tmp"

// syncFile and syncDir are the durability points of a save. A test replaces
// them to fail a write where the disk would: at the flush or at the rename.
var (
	syncFile = func(f *os.File) error { return f.Sync() }
	syncDir  = func(dir string) error {
		handle, err := os.Open(dir)
		if err != nil {
			return err
		}
		defer func() { _ = handle.Close() }()
		if err := handle.Sync(); err != nil {
			// Windows cannot flush a directory handle; the rename itself is
			// durable there, so this is not a failure of the save.
			if isDirSyncUnsupported(err) {
				return nil
			}
			return err
		}
		return nil
	}
)

// engineName is the engine a run crawls with, as the resume file records it.
func engineName(options *types.Options) string {
	switch {
	case options == nil:
		return ""
	case options.ChromeWSUrl != "" || options.Headless:
		return "headless"
	case options.HeadlessHybrid:
		return "hybrid"
	default:
		return "standard"
	}
}

// crawlFingerprint is the part of the options that decides which URLs the
// crawl accepts, deduplicates and queues. A resume that changes one of them
// would continue the saved crawl under different rules than the ones it was
// saved under, so the checkpoint records them and the resume compares them.
func crawlFingerprint(options *types.Options) map[string]string {
	if options == nil {
		return nil
	}
	join := func(values []string) string {
		// the same regex written twice is the same rule, and goflags keeps both
		unique := make([]string, 0, len(values))
		seen := make(map[string]struct{}, len(values))
		for _, value := range values {
			if _, dup := seen[value]; dup {
				continue
			}
			seen[value] = struct{}{}
			unique = append(unique, value)
		}
		sort.Strings(unique)
		return strings.Join(unique, "\n")
	}
	return map[string]string{
		"-d":       strconv.Itoa(options.MaxDepth),
		"-fs":      options.FieldScope,
		"-ns":      strconv.FormatBool(options.NoScope),
		"-cs":      join(options.Scope),
		"-cos":     join(options.OutOfScope),
		"-exclude": join(options.Exclude),
		"-iqp":     strconv.FormatBool(options.IgnoreQueryParams),
		"-fsu":     strconv.FormatBool(options.FilterSimilar),
		// the threshold decides which path positions collapse into one, and the
		// content filter decides whether a repeated body is crawled at all, so
		// both change which URLs the crawl accepts
		"-fst":  strconv.Itoa(options.FilterSimilarThreshold),
		"-duf":  strconv.FormatBool(options.DisableUniqueFilter),
		"-pc":   strconv.FormatBool(options.PathClimb),
		"-mdp":  strconv.Itoa(options.MaxDomainPages),
		"-dr":   strconv.FormatBool(options.DisableRedirects),
		"-ef":   join(options.ExtensionFilter),
		"-em":   join(options.ExtensionsMatch),
		"-ndef": strconv.FormatBool(options.NoDefaultExtFilter),
		// page content similarity decides whether a repeated body is parsed
		// and crawled, so it changes which URLs the crawl accepts
		"-pcs":  strconv.FormatBool(options.ContentSimilarityEnabled()),
		"-pcsm": options.PageContentSimilarMode,
		"-pcsd": strconv.Itoa(options.PageContentSimilarDistance),
		"-pcst": options.PageContentSimilarThresholdStr,
		"-pcsn": strconv.Itoa(options.PageContentSimilarBudget),
	}
}

// normalizeFingerprint maps old flag keys onto the current ones so a checkpoint
// written before a rename still compares with the options the run uses.
func normalizeFingerprint(options map[string]string) map[string]string {
	if len(options) == 0 {
		return options
	}
	_, hasNew := options["-dr"]
	_, hasOld := options["-drs"]
	if !hasOld || hasNew {
		return options
	}
	normalized := make(map[string]string, len(options))
	for flag, value := range options {
		if flag == "-drs" {
			flag = "-dr"
		}
		normalized[flag] = value
	}
	return normalized
}

// fingerprintDiff lists the options whose value changed since the crawl was
// saved, as flag: saved value -> current value, in a stable order.
func fingerprintDiff(saved, current map[string]string) []string {
	if len(saved) == 0 || len(current) == 0 {
		// a checkpoint from before the options were recorded says nothing about
		// the rules it was crawled under
		return nil
	}
	saved = normalizeFingerprint(saved)
	current = normalizeFingerprint(current)
	flags := make([]string, 0, len(saved))
	for flag := range saved {
		flags = append(flags, flag)
	}
	sort.Strings(flags)
	var diff []string
	for _, flag := range flags {
		if saved[flag] == current[flag] {
			continue
		}
		diff = append(diff, fmt.Sprintf("%s: %s -> %s", flag, printable(saved[flag]), printable(current[flag])))
	}
	return diff
}

// printable keeps an empty value visible in a diff line.
func printable(value string) string {
	if value == "" {
		return "(unset)"
	}
	return value
}

// readResumeState reads a checkpoint. The error names the file and how much of
// it could be read, because a truncated file is what a save that was killed
// mid-write leaves behind, and that is what the user has to be told.
func readResumeState(path string) (*RunnerState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errkit.Wrap(err, "could not read the resume file")
	}
	state := &RunnerState{}
	if err := json.Unmarshal(data, state); err != nil {
		return nil, errkit.Newf("the resume file %s is not a valid checkpoint (%d bytes): %s", path, len(data), err)
	}
	if state.InFlightUrls == nil {
		return nil, errkit.Newf("the resume file %s has no in-flight urls", path)
	}
	return state, nil
}

// dropLegacyVisitedKeys clears the visited dedupe keys a resume file written
// before format 3 saved, both the finished seeds' and each seed's own, and
// reports whether it removed any.
func dropLegacyVisitedKeys(state *RunnerState) bool {
	dropped := len(state.Visited) > 0
	state.Visited = nil
	for _, seed := range state.Seeds {
		if seed == nil || len(seed.Visited) == 0 {
			continue
		}
		dropped = true
		seed.Visited = nil
	}
	return dropped
}

// validateResumeState reports whether this run can continue the crawl the file
// describes. A checkpoint that cannot be continued is an error, not a quiet
// start over: the flag promises to continue a crawl, and a crawl of a large
// target that silently begins again costs the user the whole run.
func validateResumeState(state *RunnerState, engine, path string, options *types.Options) error {
	if state.Version > resumeStateVersion {
		return errkit.Newf("the resume file %s was written by a newer katana (format %d, this build reads %d)", path, state.Version, resumeStateVersion)
	}
	if state.Version < 3 && dropLegacyVisitedKeys(state) {
		// The visited keys predate the POST method prefix, so a bare
		// "url:body" key may have been a completed POST or a GET URL with a
		// colon in its path. Restoring it as-is would mark that GET seen and
		// skip it if it was really the POST, and prefixing it would skip the
		// POST if it was really the GET, so the keys go and the pending
		// requests, which record their method, stay. The crawl may repeat
		// some finished requests; it will not skip unfinished ones.
		gologger.Warning().Msgf("The resume file %s was written before POST dedupe keys carried their method (format %d): its saved visited keys cannot be told apart from GET URLs, so they are dropped and some finished requests may be crawled again. The pending requests are kept.\n", path, state.Version)
	}
	if state.Version < 2 {
		// a file written before the format was versioned. One that carries seed
		// state is as good as a versioned file: the seeds continue where they
		// stopped. One that carries only a seed list can only be restarted, and
		// the run says so rather than letting it look like a continuation.
		if len(state.Seeds) == 0 {
			gologger.Warning().Msgf("The resume file %s carries no crawl state: every seed starts over from its seed URL.\n", path)
		} else if engine == "headless" {
			gologger.Warning().Msgf("The resume file %s carries crawl state the headless engine cannot continue from: the seeds that had not finished start over from their seed URL.\n", path)
		} else {
			gologger.Info().Msgf("The resume file %s carries crawl state without a format version; continuing from it.\n", path)
		}
		return nil
	}
	if !state.Checkpointed {
		// the file still lists the seeds that had not finished, so a resume
		// crawls only those, each from its seed URL, as it always has
		writer := state.Engine
		if writer == "" {
			writer = "unknown"
		}
		gologger.Warning().Msgf("The resume file %s was written by a crawl that could not save where it stopped (engine: %s): the seeds that had not finished start over from their seed URL.\n", path, writer)
		return nil
	}
	if state.Engine != "" && engine != "" && state.Engine != engine {
		return errkit.Newf("the resume file %s was written by a %s crawl, and this run crawls with %s: the saved crawl state cannot be applied", path, state.Engine, engine)
	}
	if diff := fingerprintDiff(state.Options, crawlFingerprint(options)); len(diff) > 0 {
		return errkit.Newf("the resume file %s was written with different crawl options than this run uses (%s), so the saved crawl would continue under other rules than the ones it was saved under", path, strings.Join(diff, ", "))
	}
	return nil
}

// writeStateFileAtomic replaces path with data so that a crash at any point
// leaves either the previous checkpoint or the new one, never a partial file.
//
// The state is written to a temporary file in the checkpoint's directory, flushed
// to disk, and renamed over the checkpoint. The directory is flushed after the
// rename so the new name is durable too. A save that fails at any step removes
// the temporary file and leaves the checkpoint it was replacing untouched.
func writeStateFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	sweepStaleTemps(dir)
	tmp, err := os.CreateTemp(dir, resumeTempPattern)
	if err != nil {
		return errkit.Wrap(err, "could not create the resume file")
	}
	tmpPath := tmp.Name()
	// the checkpoint holds request headers and bodies, which can carry credentials
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return errkit.Wrap(err, "could not set the resume file mode")
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return errkit.Wrap(err, "could not write the resume file")
	}
	if err := syncFile(tmp); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return errkit.Wrap(err, "could not flush the resume file")
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return errkit.Wrap(err, "could not close the resume file")
	}
	// The previous checkpoint is kept under a backup name until the rename is
	// durable, so a save that fails after the rename can put it back.
	backupPath := path + previousGenerationSuffix
	_ = os.Remove(backupPath)
	hadPrevious := false
	if _, statErr := os.Stat(path); statErr == nil {
		if linkErr := os.Link(path, backupPath); linkErr == nil {
			hadPrevious = true
		} else if copyErr := copyFile(path, backupPath); copyErr == nil {
			hadPrevious = true
		} else {
			// the checkpoint is there and neither way of keeping a copy of it
			// worked, so a save that fails after the rename could not put it
			// back: leave the checkpoint as it is and report the failure
			_ = os.Remove(tmpPath)
			return errkit.Wrap(copyErr, "could not keep a copy of the previous resume file")
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		if hadPrevious {
			_ = os.Remove(backupPath)
		}
		return errkit.Wrap(err, "could not replace the resume file")
	}
	if err := syncDir(dir); err != nil {
		// the replacement is in place but not durable: put the previous
		// checkpoint back so the save leaves what it found
		if hadPrevious {
			if restoreErr := os.Rename(backupPath, path); restoreErr == nil {
				_ = syncDir(dir)
			} else {
				// the previous checkpoint could not be put back: name where it
				// is, so it can be recovered by hand
				return errkit.New(fmt.Sprintf("could not flush the directory of the resume file, and the previous one is at %s: %v", backupPath, restoreErr))
			}
		}
		return errkit.Wrap(err, "could not flush the directory of the resume file")
	}
	if hadPrevious {
		_ = os.Remove(backupPath)
	}
	return nil
}

// previousGenerationSuffix names the copy of the checkpoint a save is
// replacing, kept until the replacement is durable.
const previousGenerationSuffix = ".previous"

// copyFile copies src to dst with the source's mode, for a filesystem that
// cannot hard link the checkpoint.
func copyFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, info.Mode().Perm()); err != nil {
		return err
	}
	return os.Chmod(dst, info.Mode().Perm())
}

// staleTempAge is how old a temporary checkpoint has to be before a save
// removes it. A save killed between creating its temporary file and renaming it
// leaves one behind, and nothing else would ever remove it.
const staleTempAge = time.Hour

// sweepStaleTemps removes the temporary files of saves that were killed. A
// temporary file younger than staleTempAge is left alone: it may belong to a
// save that is running in another process.
func sweepStaleTemps(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasPrefix(name, ".katana-resume-") || !strings.HasSuffix(name, ".tmp") {
			continue
		}
		info, err := entry.Info()
		if err != nil || time.Since(info.ModTime()) < staleTempAge {
			continue
		}
		_ = os.Remove(filepath.Join(dir, name))
	}
}

// isDirSyncUnsupported reports the error Windows returns for a directory that
// cannot be flushed as a file.
func isDirSyncUnsupported(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "access is denied") || strings.Contains(message, "invalid argument") || strings.Contains(message, "not supported")
}

// String makes a resume state printable in a log line without its URLs.
func (state *RunnerState) String() string {
	if state == nil {
		return "<nil>"
	}
	return fmt.Sprintf("resume state v%d engine=%s checkpointed=%t seeds=%d in-flight=%d",
		state.Version, state.Engine, state.Checkpointed, len(state.Seeds), len(state.InFlightUrls.GetAll()))
}
