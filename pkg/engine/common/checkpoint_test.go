package common

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/stretchr/testify/require"
)

func newTestQueue(t *testing.T) *queue.Queue {
	t.Helper()
	q, err := queue.New("depth-first")
	require.NoError(t, err)
	return q
}

func urlsOf(state *SeedState) []string {
	var urls []string
	for _, r := range state.Pending {
		urls = append(urls, r.URL)
	}
	return urls
}

func TestRequestStateKeepsCustomFields(t *testing.T) {
	r := &navigation.Request{
		Method:       "GET",
		URL:          "https://a.example/x",
		CustomFields: map[string][]string{"token": {"abc", "def"}},
	}
	data, err := json.Marshal(requestState(r))
	require.NoError(t, err)
	var state RequestState
	require.NoError(t, json.Unmarshal(data, &state))
	require.Equal(t, r.CustomFields, state.request().CustomFields)
}

func TestCheckpointKeepsSeedsThatHaveNotStarted(t *testing.T) {
	s := &Shared{}
	s.EnableCheckpoint()
	s.SetResumeState(map[string]*SeedState{
		"https://a.example": {Pending: []RequestState{{URL: "https://a.example/a1"}}},
		"https://b.example": {Pending: []RequestState{{URL: "https://b.example/b1"}}, Visited: []string{"https://b.example/b0"}},
	})

	// the crawl of A starts and finishes its setup; B is still waiting
	require.NotNil(t, s.takeResumeState("https://a.example"))
	qa := newTestQueue(t)
	s.trackSession("https://a.example", qa)
	qa.Push(&navigation.Request{URL: "https://a.example/a2"}, 0)
	s.sessionReady(qa)

	states := s.Checkpoint()
	require.Equal(t, []string{"https://a.example/a2"}, urlsOf(states["https://a.example"]), "the active session replaces its saved state")
	require.Contains(t, states, "https://b.example", "a seed that has not started keeps its saved state")
	require.Equal(t, []string{"https://b.example/b1"}, urlsOf(states["https://b.example"]))
	require.Equal(t, []string{"https://b.example/b0"}, states["https://b.example"].Visited)
}

func TestCheckpointSkipsSessionsThatAreStillSettingUp(t *testing.T) {
	s := &Shared{}
	s.EnableCheckpoint()

	// a fresh seed whose root and known files are not queued yet has no state,
	// so a resume starts it over instead of treating it as empty
	q := newTestQueue(t)
	s.trackSession("https://a.example", q)
	require.NotContains(t, s.Checkpoint(), "https://a.example")

	// a seed restored from a state keeps that state until it is set up again
	saved := &SeedState{Pending: []RequestState{{URL: "https://b.example/b1"}}}
	s.SetResumeState(map[string]*SeedState{"https://b.example": saved})
	require.Same(t, saved, s.takeResumeState("https://b.example"))
	qb := newTestQueue(t)
	s.trackSession("https://b.example", qb)
	s.setSessionResumed(qb, saved)
	require.Same(t, saved, s.Checkpoint()["https://b.example"])

	s.sessionReady(q)
	require.Contains(t, s.Checkpoint(), "https://a.example")
}

func TestReleaseCheckpointKeepsTheURLsOfFinishedSeeds(t *testing.T) {
	s := &Shared{}
	s.EnableCheckpoint()

	// A finishes with nothing left to do
	qa := newTestQueue(t)
	s.trackSession("https://a.example", qa)
	s.sessionReady(qa)
	s.markVisited(qa, "https://a.example/seen")
	s.ReleaseCheckpoint("https://a.example")

	// B stops early with a request left
	qb := newTestQueue(t)
	s.trackSession("https://b.example", qb)
	s.sessionReady(qb)
	qb.Push(&navigation.Request{URL: "https://b.example/left"}, 0)
	s.markVisited(qb, "https://b.example/left")
	s.ReleaseCheckpoint("https://b.example")

	require.Equal(t, []string{"https://a.example/seen"}, s.FinishedVisited(),
		"what a finished seed saw is still seen; a seed that stopped early is not finished")
}

func TestCheckpointPreservesMethodScopedVisitedKeys(t *testing.T) {
	shared, _ := newTestShared(2)
	shared.EnableCheckpoint()
	q := newTestQueue(t)
	shared.trackSession("https://example.com", q)
	shared.sessionReady(q)

	putReq := &navigation.Request{Method: http.MethodPut, URL: "https://example.com/item", Depth: 1}
	shared.Enqueue(q, putReq)

	states := shared.Checkpoint()
	saved := states["https://example.com"]
	require.NotNil(t, saved)
	require.Contains(t, saved.Visited, "PUT https://example.com/item:")

	// After restoring into a fresh Shared, PUT must be marked visited while POST remains unvisited.
	resumed, _ := newTestShared(2)
	resumed.EnableCheckpoint()
	resumedQ := newTestQueue(t)
	resumed.restoreSeed(resumedQ, saved)
	require.True(t, resumed.Options.UniqueFilter.HasURL(resumed.uniqueKey(putReq)))
	postReq := &navigation.Request{Method: http.MethodPost, URL: "https://example.com/item", Depth: 1}
	require.False(t, resumed.Options.UniqueFilter.HasURL(resumed.uniqueKey(postReq)))
}

// a seed written in its own script is tracked under the seed the caller gave,
// which is the key it releases the crawl with: keyed by the ASCII form it
// requests instead, the session was never released and the finished crawl was
// never recorded.
func TestCrawlSessionIsTrackedUnderTheSeedTheCallerGave(t *testing.T) {
	shared, _ := newTestShared(2)
	shared.EnableCheckpoint()

	seed := "https://例子.中国/x"
	session, err := shared.NewCrawlSessionWithURL(seed)
	require.NoError(t, err)
	t.Cleanup(session.Close)

	require.Contains(t, shared.checkpoint.sessions, seed,
		"the session is not tracked under the seed the caller releases it with")
	shared.ReleaseCheckpoint(seed)
	require.NotContains(t, shared.checkpoint.sessions, seed, "the session was not released")
}
