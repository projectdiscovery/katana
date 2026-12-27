package common

import (
	"sync"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
)

// RequestState is a navigation request in a checkpoint.
type RequestState struct {
	Method         string            `json:"method,omitempty"`
	URL            string            `json:"url"`
	Body           string            `json:"body,omitempty"`
	Depth          int               `json:"depth,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Tag            string            `json:"tag,omitempty"`
	Attribute      string            `json:"attribute,omitempty"`
	RootHostname   string            `json:"root_hostname,omitempty"`
	Source         string            `json:"source,omitempty"`
	SkipValidation bool              `json:"skip_validation,omitempty"`
	Agent          string            `json:"agent,omitempty"`
	// CustomFields are the values extracted for custom fields, which the
	// resumed request cannot get again if the page has changed.
	CustomFields map[string][]string `json:"custom_fields,omitempty"`
}

// SeedState is what a crawl of one seed URL needs to continue where it
// stopped: the requests still to make and the URLs already queued, so that
// pages that were crawled are not requested again.
type SeedState struct {
	Pending []RequestState `json:"pending,omitempty"`
	Visited []string       `json:"visited,omitempty"`
}

func requestState(r *navigation.Request) RequestState {
	return RequestState{
		Method:         r.Method,
		URL:            r.URL,
		Body:           r.Body,
		Depth:          r.Depth,
		Headers:        r.Headers,
		Tag:            r.Tag,
		Attribute:      r.Attribute,
		RootHostname:   r.RootHostname,
		Source:         r.Source,
		SkipValidation: r.SkipValidation,
		Agent:          r.Agent,
		CustomFields:   r.CustomFields,
	}
}

func (r RequestState) request() *navigation.Request {
	return &navigation.Request{
		Method:         r.Method,
		URL:            r.URL,
		Body:           r.Body,
		Depth:          r.Depth,
		Headers:        r.Headers,
		Tag:            r.Tag,
		Attribute:      r.Attribute,
		RootHostname:   r.RootHostname,
		Source:         r.Source,
		SkipValidation: r.SkipValidation,
		Agent:          r.Agent,
		CustomFields:   r.CustomFields,
	}
}

// checkpointSession is the part of a crawl session a checkpoint is made from.
type checkpointSession struct {
	queue   *queue.Queue
	mu      sync.Mutex
	visited map[string]struct{}
	// ready is set once the session holds its root request and known files.
	// Until then it is not a resumable state: resuming one that stopped half
	// way would skip the work it never got to queue.
	ready bool
	// resumed is the state the session was restored from. It stays the
	// checkpoint of the seed until the session is ready.
	resumed *SeedState
	// dropped holds the requests that were handed to a worker and released
	// without being made, because the run ended while they waited out a delay
	// or a rate limit. They were accepted for the queue but never fetched, so
	// they are kept pending in the checkpoint and left out of the completed
	// set: a resumed run has to request them.
	dropped map[string]*navigation.Request
}

func (c *checkpointSession) markVisited(url string) {
	c.mu.Lock()
	c.visited[url] = struct{}{}
	c.mu.Unlock()
}

// checkpointer records the crawl sessions of a crawler for checkpoints and
// holds the state a resumed run starts from.
type checkpointer struct {
	mu       sync.Mutex
	sessions map[string]*checkpointSession
	resume   map[string]*SeedState
	byQueue  map[*queue.Queue]*checkpointSession
	// finished holds the URLs seen by the seeds that completed. The unique
	// filter is shared by every seed, so they stay seen for the seeds that
	// are still running.
	finished map[string]struct{}
	// pending holds the stable identities of the requests a resumed seed
	// still has to make. The identity does not go through the similarity
	// fingerprint, whose key for a URL changes as the path trie learns, so
	// a rediscovery of a pending request is recognised however the trie
	// has moved since the request was marked.
	pending map[string]struct{}
	// capture is held for reading while requests are enqueued and for writing
	// while a checkpoint is taken, so a checkpoint never holds a URL as seen
	// whose request it has not captured.
	capture sync.RWMutex
}

// EnableCheckpoint makes the crawler record its crawl sessions so Checkpoint
// can describe them. Crawlers that do not call it have no checkpoints.
func (s *Shared) EnableCheckpoint() {
	s.checkpoint = &checkpointer{
		sessions: make(map[string]*checkpointSession),
		byQueue:  make(map[*queue.Queue]*checkpointSession),
		finished: make(map[string]struct{}),
		pending:  make(map[string]struct{}),
	}
}

// SetResumeState sets the seed states a resumed run continues from. A seed
// without a state is crawled from the start.
//
// Every starting seed's pending requests are marked pending here, before any seed
// starts: the unique filter is shared, and restoreSeed only runs when its
// own seed starts, so without this a seed that runs first could fetch a URL
// another seed still has pending and that seed would fetch it again when it
// restored. The restore pushes stay unconditional, so marking a request
// seen does not discard its pending work. This matters most for a
// checkpoint written before POST dedupe keys carried their method, whose
// visited lists are dropped on resume: the pending keys are the only record
// left that those requests were already accepted.
func (s *Shared) SetResumeState(states map[string]*SeedState) {
	if s.checkpoint == nil {
		return
	}
	s.checkpoint.mu.Lock()
	s.checkpoint.resume = states
	s.checkpoint.mu.Unlock()
	for seed, state := range states {
		if state == nil {
			continue
		}
		// a seed the -exclude policy denies never starts, so its pending
		// requests are not restored either: marking them seen would drop a
		// discovery of the same URL from a seed that does run, and the URL
		// would never be fetched in this run. The runner skips a seed when
		// either the target as given or its host matches the policy, so the
		// same two checks apply here.
		if s.Options != nil && s.Options.NetworkPolicy != nil &&
			(!s.Options.NetworkPolicy.Validate(seed) || !ValidateNetworkPolicy(s.Options.NetworkPolicy, seed)) {
			continue
		}
		for _, r := range state.Pending {
			s.markPending(r.request())
		}
	}
}

// markPending records the stable identity of a request a resumed seed still
// has to make, so Enqueue drops a rediscovery of it instead of queueing it a
// second time. The identity skips the similarity fingerprint: that key
// drifts as the path trie promotes segments, so a key recorded before the
// crawl starts may no longer be the key a later discovery computes.
func (s *Shared) markPending(request *navigation.Request) {
	if s.checkpoint == nil {
		return
	}
	if key := s.stableKey(request); key != "" {
		s.checkpoint.mu.Lock()
		s.checkpoint.pending[key] = struct{}{}
		s.checkpoint.mu.Unlock()
	}
}

// isPending reports whether the request is one a resumed seed still has to
// make, under the same stable identity markPending recorded.
func (s *Shared) isPending(request *navigation.Request) bool {
	if s.checkpoint == nil {
		return false
	}
	key := s.stableKey(request)
	if key == "" {
		return false
	}
	s.checkpoint.mu.Lock()
	defer s.checkpoint.mu.Unlock()
	_, ok := s.checkpoint.pending[key]
	return ok
}

// takeResumeState returns and clears the resume state of a seed.
func (s *Shared) takeResumeState(seed string) *SeedState {
	if s.checkpoint == nil {
		return nil
	}
	s.checkpoint.mu.Lock()
	defer s.checkpoint.mu.Unlock()
	state := s.checkpoint.resume[seed]
	delete(s.checkpoint.resume, seed)
	return state
}

// trackSession registers the queue of the crawl of a seed.
func (s *Shared) trackSession(seed string, q *queue.Queue) {
	if s.checkpoint == nil {
		return
	}
	q.EnableTracking()
	session := &checkpointSession{queue: q, visited: make(map[string]struct{}), dropped: make(map[string]*navigation.Request)}
	s.checkpoint.mu.Lock()
	s.checkpoint.sessions[seed] = session
	s.checkpoint.byQueue[q] = session
	s.checkpoint.mu.Unlock()
}

// setSessionResumed records the state a session is restored from.
func (s *Shared) setSessionResumed(q *queue.Queue, state *SeedState) {
	if s.checkpoint == nil {
		return
	}
	s.checkpoint.mu.Lock()
	session := s.checkpoint.byQueue[q]
	s.checkpoint.mu.Unlock()
	if session != nil {
		session.mu.Lock()
		session.resumed = state
		session.mu.Unlock()
	}
}

// sessionReady marks the session of a queue as complete enough to checkpoint.
func (s *Shared) sessionReady(q *queue.Queue) {
	if s.checkpoint == nil {
		return
	}
	s.checkpoint.mu.Lock()
	session := s.checkpoint.byQueue[q]
	s.checkpoint.mu.Unlock()
	if session != nil {
		session.mu.Lock()
		session.ready = true
		session.resumed = nil
		session.mu.Unlock()
	}
}

// FinishedVisited returns the URLs seen by the seeds that have completed, so
// a resumed run does not request them again from the seeds that are left.
func (s *Shared) FinishedVisited() []string {
	if s.checkpoint == nil {
		return nil
	}
	s.checkpoint.mu.Lock()
	defer s.checkpoint.mu.Unlock()
	urls := make([]string, 0, len(s.checkpoint.finished))
	for url := range s.checkpoint.finished {
		urls = append(urls, url)
	}
	return urls
}

// SetResumeVisited marks the URLs seen by the seeds that completed in the run
// being resumed.
func (s *Shared) SetResumeVisited(urls []string) {
	if s.checkpoint == nil {
		return
	}
	s.checkpoint.mu.Lock()
	for _, url := range urls {
		s.checkpoint.finished[url] = struct{}{}
	}
	s.checkpoint.mu.Unlock()
	for _, url := range urls {
		s.Options.UniqueFilter.UniqueURL(url)
	}
}

// MarkSeen marks URLs as seen by the unique filter without counting them as
// completed. They were accepted for the queue by a seed whose own state carries
// its pending requests, so they must not enter the completed set: a seed that
// drops out of the saved state takes its pending requests with it, and a URL
// marked completed would then be skipped without ever being fetched.
func (s *Shared) MarkSeen(urls []string) {
	if s.checkpoint == nil {
		return
	}
	for _, url := range urls {
		s.Options.UniqueFilter.UniqueURL(url)
	}
}

// ReleaseCheckpoint forgets the crawl of a seed that has finished.
func (s *Shared) ReleaseCheckpoint(seed string) {
	if s.checkpoint == nil {
		return
	}
	s.checkpoint.mu.Lock()
	defer s.checkpoint.mu.Unlock()
	if session, ok := s.checkpoint.sessions[seed]; ok {
		// a seed that stopped early is not finished: its URLs are only valid
		// together with the requests it had left, which are gone now
		if pending, active := session.queue.Snapshot(); len(pending) == 0 && len(active) == 0 {
			session.mu.Lock()
			for url := range session.visited {
				// a request that was dropped before it was made is not
				// finished: the resume has to request it again
				if _, dropped := session.dropped[url]; dropped {
					continue
				}
				s.checkpoint.finished[url] = struct{}{}
			}
			session.mu.Unlock()
		}
		delete(s.checkpoint.byQueue, session.queue)
		delete(s.checkpoint.sessions, seed)
	}
}

// markVisited records a URL the unique filter accepted for the queue.
func (s *Shared) markVisited(q *queue.Queue, url string) {
	if s.checkpoint == nil {
		return
	}
	s.checkpoint.mu.Lock()
	session := s.checkpoint.byQueue[q]
	s.checkpoint.mu.Unlock()
	if session != nil {
		session.markVisited(url)
	}
}

// markDropped records a request that was handed to a worker and released
// without being made, so the completed set does not claim it was fetched and
// the checkpoint keeps it pending for the resume.
func (s *Shared) markDropped(q *queue.Queue, url string, request *navigation.Request) {
	if s.checkpoint == nil {
		return
	}
	s.checkpoint.mu.Lock()
	session := s.checkpoint.byQueue[q]
	s.checkpoint.mu.Unlock()
	if session != nil {
		session.mu.Lock()
		session.dropped[url] = request
		session.mu.Unlock()
	}
}

// Checkpoint describes the crawl sessions that are running, by seed URL, and
// the seeds of a resumed run that have not started yet. A request that was
// handed to a worker and has not finished is pending: it is requested again on
// resume, which is safe, where dropping it would lose the links it has not yet
// been parsed for. A session that is still setting up is described by the
// state it was restored from, or left out so that its seed starts over.
func (s *Shared) Checkpoint() map[string]*SeedState {
	if s.checkpoint == nil {
		return nil
	}
	// no request is being enqueued while the queues and the seen URLs are read
	s.checkpoint.capture.Lock()
	defer s.checkpoint.capture.Unlock()

	s.checkpoint.mu.Lock()
	sessions := make(map[string]*checkpointSession, len(s.checkpoint.sessions))
	for seed, session := range s.checkpoint.sessions {
		sessions[seed] = session
	}
	states := make(map[string]*SeedState, len(sessions)+len(s.checkpoint.resume))
	for seed, state := range s.checkpoint.resume {
		states[seed] = state
	}
	s.checkpoint.mu.Unlock()

	for seed, session := range sessions {
		session.mu.Lock()
		ready, resumed := session.ready, session.resumed
		session.mu.Unlock()
		if !ready {
			if resumed != nil {
				states[seed] = resumed
			} else {
				delete(states, seed)
			}
			continue
		}
		pending, active := session.queue.Snapshot()
		state := &SeedState{}
		seen := make(map[*navigation.Request]struct{})
		for _, items := range [][]interface{}{active, pending} {
			for _, item := range items {
				request, ok := item.(*navigation.Request)
				if !ok {
					continue
				}
				if _, dup := seen[request]; dup {
					continue
				}
				seen[request] = struct{}{}
				state.Pending = append(state.Pending, requestState(request))
			}
		}
		session.mu.Lock()
		state.Visited = make([]string, 0, len(session.visited))
		for url := range session.visited {
			state.Visited = append(state.Visited, url)
		}
		// a request that was dropped before it was made is not finished and is
		// no longer in the queue, so it is carried here or the resume would
		// mark it seen and never request it
		for _, request := range session.dropped {
			if _, dup := seen[request]; dup {
				continue
			}
			seen[request] = struct{}{}
			state.Pending = append(state.Pending, requestState(request))
		}
		session.mu.Unlock()
		states[seed] = state
	}
	return states
}

// restoreSeed continues a crawl from a checkpoint: it marks the visited URLs
// as seen and queues the pending requests, without going through Enqueue so
// they are not filtered a second time. A pending request is marked seen too:
// its key used to ride along in the visited list, but a checkpoint written
// before POST dedupe keys carried their method has that list dropped on
// resume, and without the mark a link discovered by the resumed crawl would
// queue the pending request a second time.
func (s *Shared) restoreSeed(q *queue.Queue, state *SeedState) {
	for _, url := range state.Visited {
		s.Options.UniqueFilter.UniqueURL(url)
		s.markVisited(q, url)
	}
	for _, r := range state.Pending {
		request := r.request()
		s.markPending(request)
		if key := s.uniqueKey(request); key != "" {
			s.Options.UniqueFilter.UniqueURL(key)
			s.markVisited(q, key)
		}
		q.Push(request, s.priority(request))
	}
}
