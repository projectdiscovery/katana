package common

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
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

// A checkpoint written before POST dedupe keys carried their method resumes
// with its visited list dropped, so a pending request's key is not restored
// from there. restoreSeed must mark it seen itself, or a link the resumed
// crawl discovers queues the pending request a second time.
func TestRestoreSeedMarksPendingRequestsAsSeen(t *testing.T) {
	shared, _ := newTestShared(2)
	shared.EnableCheckpoint()
	q := newTestQueue(t)
	shared.trackSession("https://example.com", q)
	shared.sessionReady(q)

	saved := &SeedState{Pending: []RequestState{
		{Method: http.MethodGet, URL: "https://example.com/x", Depth: 1},
		{Method: http.MethodPost, URL: "https://example.com/search", Body: "q=katana", Depth: 1},
	}}
	shared.restoreSeed(q, saved)

	getReq := &navigation.Request{Method: http.MethodGet, URL: "https://example.com/x", Depth: 1}
	require.True(t, shared.Options.UniqueFilter.HasURL(shared.uniqueKey(getReq)),
		"a pending GET is already seen, so a rediscovered link does not queue it again")
	postReq := &navigation.Request{Method: http.MethodPost, URL: "https://example.com/search", Body: "q=katana", Depth: 1}
	require.True(t, shared.Options.UniqueFilter.HasURL(shared.uniqueKey(postReq)),
		"a pending POST is already seen under its method-prefixed key")

	// the marks are part of the session state, so the next checkpoint carries
	// the pending keys in its visited list again
	states := shared.Checkpoint()
	require.Contains(t, states["https://example.com"].Visited, shared.uniqueKey(getReq))
	require.Contains(t, states["https://example.com"].Visited, shared.uniqueKey(postReq))
}

// The unique filter is shared across seeds and restoreSeed only runs when
// its own seed starts, so SetResumeState must mark every seed's pending
// requests seen up front: otherwise a seed that runs first fetches a URL
// another seed still has pending, and that seed fetches it again on restore.
func TestSetResumeStateMarksPendingRequestsFromEverySeedAsSeen(t *testing.T) {
	shared, _ := newTestShared(2)
	shared.EnableCheckpoint()

	shared.SetResumeState(map[string]*SeedState{
		"https://a.example": {Pending: []RequestState{
			{Method: http.MethodGet, URL: "https://a.example/page", Depth: 1},
		}},
		"https://b.example": {Pending: []RequestState{
			{Method: http.MethodGet, URL: "https://example.com/shared", Depth: 1},
			{Method: http.MethodPost, URL: "https://example.com/search", Body: "q=katana", Depth: 1},
		}},
	})

	// a rediscovery from the seed that runs first queues neither again
	qa := newTestQueue(t)
	shared.Enqueue(qa,
		&navigation.Request{Method: http.MethodGet, URL: "https://example.com/shared", Depth: 1, RootHostname: "a.example"},
		&navigation.Request{Method: http.MethodPost, URL: "https://example.com/search", Body: "q=katana", Depth: 1, RootHostname: "a.example"},
	)
	require.Equal(t, 0, qa.Len(), "another seed's pending requests are not queued a second time")

	// Seen is not completed, and the pending work is not discarded: the
	// seed's restore still queues its requests unconditionally.
	require.Empty(t, shared.FinishedVisited())
	q := newTestQueue(t)
	shared.trackSession("https://b.example", q)
	shared.sessionReady(q)
	saved := shared.takeResumeState("https://b.example")
	require.NotNil(t, saved)
	shared.restoreSeed(q, saved)
	pending, _ := q.Snapshot()
	require.Len(t, pending, 2, "pre-marking does not discard the pending requests")
}

// A seed the -exclude policy denies never starts and its pending requests
// are never restored, so they must not be marked pending either: another
// seed discovering the same URL on an allowed host has to be able to queue
// it, or it is never fetched in this run.
func TestSetResumeStateDoesNotMarkPendingOfExcludedSeed(t *testing.T) {
	shared, _ := newTestShared(2)
	shared.EnableCheckpoint()
	shared.Options.NetworkPolicy = newExcludePolicy(t, `excluded\.test`)

	shared.SetResumeState(map[string]*SeedState{
		"https://excluded.test": {Pending: []RequestState{
			{Method: http.MethodGet, URL: "https://example.com/shared", Depth: 1},
		}},
		"https://a.example": {Pending: []RequestState{
			{Method: http.MethodGet, URL: "https://a.example/page", Depth: 1},
		}},
	})

	q := newTestQueue(t)
	shared.Enqueue(q,
		&navigation.Request{Method: http.MethodGet, URL: "https://example.com/shared", Depth: 1, RootHostname: "a.example"},
		&navigation.Request{Method: http.MethodGet, URL: "https://a.example/page", Depth: 1, RootHostname: "a.example"},
	)
	require.Equal(t, 1, q.Len(), "only the excluded seed's pending URL can still be queued")
	item := <-q.Pop()
	require.Equal(t, "https://example.com/shared", item.(*navigation.Request).URL)
}

// With similarity filtering the dedupe key of a URL drifts as the path trie
// promotes segments, so a pending request marked under the key it had when
// the resume state was set is not recognised when another seed rediscovers
// it later. The pending identity has to be stable across that drift.
func TestPendingRequestSurvivesSimilarityKeyDrift(t *testing.T) {
	shared, _ := newTestShared(2, func(o *types.Options) {
		o.FilterSimilar = true
		o.FilterSimilarThreshold = 1
	})
	shared.PathTrie = utils.NewPathTrie(1)
	shared.EnableCheckpoint()

	shared.SetResumeState(map[string]*SeedState{
		"https://b.example": {Pending: []RequestState{
			{Method: http.MethodGet, URL: "https://example.com/alpha/one", Depth: 1},
			{Method: http.MethodGet, URL: "https://example.com/beta/two", Depth: 1},
		}},
	})

	// seed A runs first and rediscovers the first pending URL, after the
	// trie has promoted both path positions
	q := newTestQueue(t)
	shared.Enqueue(q, &navigation.Request{
		Method: http.MethodGet, URL: "https://example.com/alpha/one", Depth: 1, RootHostname: "a.example",
	})
	require.Equal(t, 0, q.Len(), "a pending URL is not queued again after its similarity key drifts")

	// and the restore still queues the pending work itself
	saved := shared.takeResumeState("https://b.example")
	require.NotNil(t, saved)
	shared.restoreSeed(q, saved)
	pending, _ := q.Snapshot()
	require.Len(t, pending, 2, "the pending requests are still restored")
}

// The runner skips a seed whose target matches the -exclude policy as given
// as well as by host, so a regex written against the full seed URL excludes
// it. Its pending requests must not be marked pending either.
func TestSetResumeStateDoesNotMarkPendingOfSeedExcludedByURL(t *testing.T) {
	shared, _ := newTestShared(2)
	shared.EnableCheckpoint()
	shared.Options.NetworkPolicy = newExcludePolicy(t, `^https://excluded\.test`)

	shared.SetResumeState(map[string]*SeedState{
		"https://excluded.test": {Pending: []RequestState{
			{Method: http.MethodGet, URL: "https://example.com/shared", Depth: 1},
		}},
	})

	q := newTestQueue(t)
	shared.Enqueue(q, &navigation.Request{
		Method: http.MethodGet, URL: "https://example.com/shared", Depth: 1, RootHostname: "a.example",
	})
	require.Equal(t, 1, q.Len(), "the excluded seed's pending URL stays discoverable by a running seed")
}

// A redirect to a URL another seed still has pending is fetched and reported
// when that seed restores its pending request, so recording it as a followed
// redirect would report it twice.
func TestFollowedRedirectSkipsPendingTarget(t *testing.T) {
	shared, _ := newTestShared(2)
	shared.EnableCheckpoint()
	shared.SetResumeState(map[string]*SeedState{
		"https://b.example": {Pending: []RequestState{
			{Method: http.MethodGet, URL: "https://b.example/pending", Depth: 1},
		}},
	})

	pendingTarget := &navigation.Request{Method: http.MethodGet, URL: "https://b.example/pending", Depth: 1}
	require.False(t, shared.redirectTargetIsNew(pendingTarget),
		"a pending target is reported by the seed that restores it, not as a redirect")

	otherTarget := &navigation.Request{Method: http.MethodGet, URL: "https://b.example/other", Depth: 1}
	require.True(t, shared.redirectTargetIsNew(otherTarget))
}

// An out-of-scope pending URL discovered beyond max depth is still reported
// with -display-out-scope, just as without a pending skip.
func TestPendingRequestBeyondDepthStillReportedOutOfScope(t *testing.T) {
	shared, writer := newTestShared(1, func(o *types.Options) { o.DisplayOutScope = true })
	sm, err := scope.NewManager(nil, nil, "rdn", false)
	require.NoError(t, err)
	shared.Options.ScopeManager = sm
	shared.EnableCheckpoint()
	shared.SetResumeState(map[string]*SeedState{
		"https://b.example": {Pending: []RequestState{
			{Method: http.MethodGet, URL: "https://b.example/x", Depth: 1},
		}},
	})

	q := newTestQueue(t)
	shared.Enqueue(q, &navigation.Request{
		Method: http.MethodGet, URL: "https://b.example/x", Depth: 2, RootHostname: "a.example",
	})
	require.Equal(t, 0, q.Len())
	require.Len(t, writer.results, 1, "pending URL rediscovered out of scope beyond max depth is still reported")
	require.Equal(t, ErrOutOfScope.Error(), writer.results[0].Error)
}

// The pending check must not hide out-of-scope reporting: a pending URL of
// seed B rediscovered from seed A, where it is out of scope, is still
// reported with -display-out-scope, while an in-scope rediscovery is not
// queued again and a beyond-depth one gets no max-depth line.
func TestPendingRequestStillReportedOutOfScope(t *testing.T) {
	shared, writer := newTestShared(1, func(o *types.Options) { o.DisplayOutScope = true })
	sm, err := scope.NewManager(nil, nil, "rdn", false)
	require.NoError(t, err)
	shared.Options.ScopeManager = sm
	shared.EnableCheckpoint()
	shared.SetResumeState(map[string]*SeedState{
		"https://b.example": {Pending: []RequestState{
			{Method: http.MethodGet, URL: "https://b.example/x", Depth: 1},
		}},
	})

	q := newTestQueue(t)
	// out of scope for seed A: reported, not queued
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://b.example/x", Depth: 1, RootHostname: "a.example"})
	require.Equal(t, 0, q.Len())
	require.Len(t, writer.results, 1, "pending URL rediscovered out of scope is still reported")
	require.Equal(t, ErrOutOfScope.Error(), writer.results[0].Error)

	// in scope for seed B: not queued a second time, nothing reported
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://b.example/x", Depth: 1, RootHostname: "b.example"})
	require.Equal(t, 0, q.Len(), "pending URL is not queued again in scope")
	require.Len(t, writer.results, 1)

	// beyond max depth in scope: no max-depth line for pending work
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://b.example/x", Depth: 2, RootHostname: "b.example"})
	require.Equal(t, 0, q.Len())
	require.Len(t, writer.results, 1, "pending URL gets no beyond-depth report")
}
