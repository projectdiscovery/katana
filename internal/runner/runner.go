package runner

import (
	"encoding/json"
	"os"
	"strconv"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/katana/pkg/engine"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/engine/headless"
	"github.com/projectdiscovery/katana/pkg/engine/hybrid"
	"github.com/projectdiscovery/katana/pkg/engine/standard"
	"github.com/projectdiscovery/katana/pkg/output/export"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	iputil "github.com/projectdiscovery/utils/ip"
	mapsutil "github.com/projectdiscovery/utils/maps"
	updateutils "github.com/projectdiscovery/utils/update"
	"go.uber.org/multierr"
)

// Runner creates the required resources for crawling
// and executes the crawl process.
type Runner struct {
	crawlerOptions *types.CrawlerOptions
	stdin          bool
	crawler        engine.Engine
	options        *types.Options
	state          *RunnerState
	networkpolicy  *networkpolicy.NetworkPolicy
}

type RunnerState struct {
	InFlightUrls *mapsutil.SyncLockMap[string, struct{}]
	// Seeds holds, by seed URL, where the crawl of each in-flight seed
	// stopped. It is empty for engines that cannot checkpoint and in resume
	// files written before it existed; those seeds are crawled from the start.
	Seeds map[string]*common.SeedState `json:",omitempty"`
	// Visited holds the URLs seen by the seeds that already completed.
	Visited []string `json:",omitempty"`
}

// checkpointer is implemented by the engines that can describe where a crawl
// stopped and continue from such a description.
type checkpointer interface {
	Checkpoint() map[string]*common.SeedState
	SetResumeState(map[string]*common.SeedState)
	FinishedVisited() []string
	SetResumeVisited([]string)
	MarkSeen([]string)
}

// resumeSeedVisitedKeys returns the URLs the saved seeds had already accepted
// for their queue. They are marked seen so a seed that is still running does not
// fetch them again, but they are not completed: a seed's own state is what
// carries its pending requests, and a seed that drops out of the saved state
// takes them with it, so they must not enter the completed set.
func resumeSeedVisitedKeys(state *RunnerState) []string {
	var visited []string
	for _, seed := range state.Seeds {
		if seed == nil {
			continue
		}
		visited = append(visited, seed.Visited...)
	}
	return visited
}

// New returns a new crawl runner structure
func New(options *types.Options) (*Runner, error) {
	var (
		resumeSeeds    map[string]*common.SeedState
		resumeVisited  []string
		resumeSeedKeys []string
	)
	// create the resume configuration structure
	if options.ShouldResume() {
		gologger.Info().Msg("Resuming from save checkpoint")

		file, err := os.ReadFile(options.Resume)
		if err != nil {
			return nil, err
		}

		runnerState := &RunnerState{}
		err = json.Unmarshal(file, runnerState)
		if err != nil {
			return nil, err
		}
		if runnerState.InFlightUrls == nil {
			return nil, errkit.New("resume file has no in-flight urls")
		}
		options.URLs = mapsutil.GetKeys(runnerState.InFlightUrls.GetAll())
		resumeSeeds = runnerState.Seeds
		resumeVisited = runnerState.Visited
		resumeSeedKeys = resumeSeedVisitedKeys(runnerState)
	}
	options.ConfigureOutput()
	showBanner()

	if options.Version {
		gologger.Info().Msgf("Current version: %s", version)
		return nil, nil
	}

	if !options.DisableUpdateCheck {
		latestVersion, err := updateutils.GetToolVersionCallback("katana", version)()
		if err != nil {
			if options.Verbose {
				gologger.Error().Msgf("katana version check failed: %v", err.Error())
			}
		} else {
			gologger.Info().Msgf("Current katana version %v %v", version, updateutils.GetVersionDescription(version, latestVersion))
		}
	}

	if err := initExampleFormFillConfig(); err != nil {
		return nil, errkit.Wrap(err, "could not init default config")
	}
	if err := validateOptions(options); err != nil {
		return nil, errkit.Wrap(err, "could not validate options")
	}
	// a malformed -exclude has to fail here: the runner would otherwise hold a
	// nil policy and panic on the first target
	networkPolicy, err := newNetworkPolicy(options.Exclude)
	if err != nil {
		return nil, err
	}
	if options.FormConfig != "" {
		if err := readCustomFormConfig(options.FormConfig); err != nil {
			return nil, err
		}
	}
	crawlerOptions, err := types.NewCrawlerOptions(options)
	if err != nil {
		return nil, errkit.Wrap(err, "could not create crawler options")
	}
	// the -exclude policy is consulted for every discovered URL as well, so the
	// crawler needs it, not just the seed check below
	crawlerOptions.NetworkPolicy = networkPolicy
	// Only the pure headless engine reports observed traffic.
	if options.Headless || options.ChromeWSUrl != "" {
		outputWriter, exportErr := export.Wrap(crawlerOptions.OutputWriter)
		if exportErr != nil {
			gologger.Error().Msgf("Traffic export disabled: %s\n", exportErr)
		}
		crawlerOptions.OutputWriter = outputWriter
	} else if export.Enabled() {
		gologger.Info().Msgf("Traffic export disabled: %s requires headless (-hl) mode\n", export.EnvEndpoint)
	}

	var crawler engine.Engine

	switch {
	case options.ChromeWSUrl != "":
		// When connecting to existing browser via WebSocket URL,
		// use pure headless engine with advanced crawling features
		crawler, err = headless.New(crawlerOptions)
	case options.Headless:
		crawler, err = headless.New(crawlerOptions)
	case options.HeadlessHybrid:
		crawler, err = hybrid.New(crawlerOptions)
	default:
		crawler, err = standard.New(crawlerOptions)
	}
	if err != nil {
		return nil, errkit.Wrap(err, "could not create standard crawler")
	}

	// the resume state is handed to the crawler once it exists
	if cp, ok := crawler.(checkpointer); ok {
		if len(resumeSeeds) > 0 {
			cp.SetResumeState(resumeSeeds)
		}
		if len(resumeVisited) > 0 {
			cp.SetResumeVisited(resumeVisited)
		}
		if len(resumeSeedKeys) > 0 {
			cp.MarkSeen(resumeSeedKeys)
		}
	}

	runner := &Runner{
		options:        options,
		stdin:          fileutil.HasStdin(),
		crawlerOptions: crawlerOptions,
		crawler:        crawler,
		state:          &RunnerState{InFlightUrls: mapsutil.NewSyncLockMap[string, struct{}]()},
		networkpolicy:  networkPolicy,
	}

	return runner, nil
}

// newNetworkPolicy builds the network policy from the -exclude values. A value
// the policy cannot parse is returned as an error: discarding it leaves the
// runner with a nil policy, which panics on the first target instead of
// reporting what was wrong with the flag.
func newNetworkPolicy(excludes []string) (*networkpolicy.NetworkPolicy, error) {
	var npOptions networkpolicy.Options

	for _, exclude := range excludes {
		switch {
		case exclude == "cdn":
			//implement cdn check in netoworkpolicy pkg??
			continue
		case exclude == "private-ips":
			npOptions.DenyList = append(npOptions.DenyList, networkpolicy.DefaultIPv4Denylist...)
			npOptions.DenyList = append(npOptions.DenyList, networkpolicy.DefaultIPv4DenylistRanges...)
			npOptions.DenyList = append(npOptions.DenyList, networkpolicy.DefaultIPv6Denylist...)
			npOptions.DenyList = append(npOptions.DenyList, networkpolicy.DefaultIPv6DenylistRanges...)
		case iputil.IsCIDR(exclude):
			npOptions.DenyList = append(npOptions.DenyList, exclude)
		case asn.IsASN(exclude):
			// update this to use networkpolicy pkg once https://github.com/projectdiscovery/networkpolicy/pull/55 is merged
			ips := expandASNInputValue(exclude)
			npOptions.DenyList = append(npOptions.DenyList, ips...)
		case iputil.IsPort(exclude):
			port, _ := strconv.Atoi(exclude)
			npOptions.DenyPortList = append(npOptions.DenyPortList, port)
		default:
			npOptions.DenyList = append(npOptions.DenyList, exclude)
		}
	}

	np, err := networkpolicy.New(npOptions)
	if err != nil {
		return nil, errkit.Wrap(err, "could not create network policy")
	}
	return np, nil
}

// Close closes the runner releasing resources
func (r *Runner) Close() error {
	return multierr.Combine(
		r.crawler.Close(),
		r.crawlerOptions.Close(),
	)
}

func (r *Runner) SaveState(resumeFilename string) error {
	// The in-flight set is read once, and the seeds that are saved are filtered
	// against that same reading: a seed that finishes while the checkpoint is
	// assembled would otherwise be written with its state but without being in
	// flight, and a resume only crawls the seeds that are.
	inFlight := r.state.InFlightUrls.GetAll()
	runnerState := &RunnerState{InFlightUrls: capturedInFlight(inFlight)}
	if cp, ok := r.crawler.(checkpointer); ok {
		seeds := cp.Checkpoint()
		for seed := range seeds {
			if _, running := inFlight[seed]; !running {
				delete(seeds, seed)
			}
		}
		runnerState.Seeds = seeds
		runnerState.Visited = cp.FinishedVisited()
	}
	data, err := json.Marshal(runnerState)
	if err != nil {
		return err
	}
	// the file holds request headers and bodies, which can carry credentials
	if err := os.WriteFile(resumeFilename, data, 0o600); err != nil {
		return err
	}
	// WriteFile keeps the mode of a file that already exists
	return os.Chmod(resumeFilename, 0o600)
}

// capturedInFlight copies the in-flight seeds so the resume file carries the
// set as it was read, not the live map as it is when the file is marshalled.
func capturedInFlight(inFlight map[string]struct{}) *mapsutil.SyncLockMap[string, struct{}] {
	captured := mapsutil.NewSyncLockMap[string, struct{}]()
	for seed := range inFlight {
		_ = captured.Set(seed, struct{}{})
	}
	return captured
}

func expandCIDRInputValue(value string) []string {
	var ips []string
	ipsCh, _ := mapcidr.IPAddressesAsStream(value)
	for ip := range ipsCh {
		ips = append(ips, ip)
	}
	return ips
}

func expandASNInputValue(value string) []string {
	var ips []string
	cidrs, _ := asn.GetCIDRsForASNNum(value)
	for _, cidr := range cidrs {
		ips = append(ips, expandCIDRInputValue(cidr.String())...)
	}
	return ips
}
