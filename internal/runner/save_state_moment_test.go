package runner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	mapsutil "github.com/projectdiscovery/utils/maps"
	"github.com/stretchr/testify/require"
)

// momentCrawler describes one seed and finishes it at a chosen point of
// SaveState, so the test can tell whether the resume file describes one moment.
type momentCrawler struct {
	inFlight  *mapsutil.SyncLockMap[string, struct{}]
	seed      string
	onVisited func()
}

func (c *momentCrawler) Crawl(string) error { return nil }
func (c *momentCrawler) Close() error       { return nil }

func (c *momentCrawler) Checkpoint() map[string]*common.SeedState {
	return map[string]*common.SeedState{
		c.seed: {
			Pending: []common.RequestState{{Method: "GET", URL: c.seed + "/pending"}},
			Visited: []string{c.seed},
		},
	}
}

func (c *momentCrawler) SetResumeState(map[string]*common.SeedState) {}
func (c *momentCrawler) SetResumeVisited([]string)                   {}
func (c *momentCrawler) MarkSeen([]string)                           {}

// FinishedVisited runs after SaveState has read the in-flight set for its seed
// filter and before it marshals the set, so finishing the seed here is a change
// the file must not describe half of.
func (c *momentCrawler) FinishedVisited() []string {
	if c.onVisited != nil {
		c.onVisited()
	}
	return nil
}

// The resume file has to describe one moment: a seed whose state is saved must
// be listed as in flight, because a resume only crawls the seeds that are, and
// a seed that drops out takes its pending requests with it.
func TestSaveStateDescribesOneMoment(t *testing.T) {
	inFlight := mapsutil.NewSyncLockMap[string, struct{}]()
	require.NoError(t, inFlight.Set("https://a.example", struct{}{}))
	crawler := &momentCrawler{inFlight: inFlight, seed: "https://a.example"}
	crawler.onVisited = func() { inFlight.Delete("https://a.example") }
	runner := &Runner{
		state:   &RunnerState{InFlightUrls: inFlight},
		crawler: crawler,
	}

	path := filepath.Join(t.TempDir(), "resume.cfg")
	require.NoError(t, runner.SaveState(path))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var saved RunnerState
	require.NoError(t, json.Unmarshal(data, &saved))

	_, listedInFlight := saved.InFlightUrls.GetAll()["https://a.example"]
	_, hasSavedState := saved.Seeds["https://a.example"]
	require.Equal(t, listedInFlight, hasSavedState,
		"the resume file describes two moments: in flight %v, saved state %v", listedInFlight, hasSavedState)
}
