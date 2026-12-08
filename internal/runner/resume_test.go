package runner

import (
	"encoding/json"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/common"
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
