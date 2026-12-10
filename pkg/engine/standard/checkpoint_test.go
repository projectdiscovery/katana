package standard

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

const chainLength = 8

// chainServer serves a chain of pages, /p0 linking to /p1 and so on. Requests
// for blockPath wait on release until it is closed.
type chainServer struct {
	*httptest.Server
	mu        sync.Mutex
	hits      []string
	blockPath string
	blocked   chan struct{}
	release   chan struct{}
}

func newChainServer(t *testing.T, blockPath string) *chainServer {
	t.Helper()
	cs := &chainServer{blockPath: blockPath, blocked: make(chan struct{}, 1), release: make(chan struct{})}
	cs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cs.mu.Lock()
		cs.hits = append(cs.hits, r.URL.Path)
		cs.mu.Unlock()
		if r.URL.Path == cs.blockPath {
			select {
			case cs.blocked <- struct{}{}:
			default:
			}
			<-cs.release
		}
		w.Header().Set("Content-Type", "text/html")
		var next int
		switch {
		case r.URL.Path == "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/p0">start</a></body></html>`)
		case strings.HasPrefix(r.URL.Path, "/p"):
			_, _ = fmt.Sscanf(r.URL.Path, "/p%d", &next)
			if next+1 < chainLength {
				_, _ = fmt.Fprintf(w, `<html><body>page %d<a href="/p%d">next</a></body></html>`, next, next+1)
				return
			}
			_, _ = fmt.Fprintf(w, `<html><body>page %d</body></html>`, next)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(cs.Close)
	return cs
}

func (cs *chainServer) takeHits() []string {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	hits := cs.hits
	cs.hits = nil
	sort.Strings(hits)
	return hits
}

func newCheckpointCrawler(t *testing.T, onResult func(output.Result)) *Crawler {
	t.Helper()
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:     chainLength + 2,
		FieldScope:   "rdn",
		BodyReadSize: math.MaxInt,
		Timeout:      5,
		Retries:      1,
		Concurrency:  1,
		Parallelism:  1,
		RateLimit:    150,
		Strategy:     "depth-first",
		Silent:       true,
		OnResult:     onResult,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	return crawler
}

func TestCheckpointResumeContinuesWhereTheCrawlStopped(t *testing.T) {
	srv := newChainServer(t, "/p3")

	// first run: stop it while /p3 is in flight
	first := newCheckpointCrawler(t, func(output.Result) {})
	done := make(chan error, 1)
	go func() { done <- first.Crawl(srv.URL) }()
	select {
	case <-srv.blocked:
	case <-time.After(10 * time.Second):
		t.Fatal("the crawl never reached /p3")
	}
	checkpoint := first.Checkpoint()
	close(srv.release)
	require.NoError(t, <-done)

	require.Contains(t, checkpoint, srv.URL)
	state := checkpoint[srv.URL]
	var pending []string
	for _, r := range state.Pending {
		pending = append(pending, strings.TrimPrefix(r.URL, srv.URL))
	}
	require.Equal(t, []string{"/p3"}, pending, "the in-flight request is pending, finished ones are not")
	require.Contains(t, state.Visited, srv.URL+"/p3")
	require.Contains(t, state.Visited, srv.URL+"/p0")
	require.Contains(t, state.Visited, srv.URL, "the seed itself is seen, a page that links back to it is not crawled again")

	// the state survives the resume file
	data, err := json.Marshal(map[string]*common.SeedState(checkpoint))
	require.NoError(t, err)
	restored := map[string]*common.SeedState{}
	require.NoError(t, json.Unmarshal(data, &restored))

	// second run: a new crawler, as after a restart
	srv.takeHits()
	var (
		mu      sync.Mutex
		results []string
	)
	second := newCheckpointCrawler(t, func(r output.Result) {
		mu.Lock()
		defer mu.Unlock()
		results = append(results, strings.TrimPrefix(r.Request.URL, srv.URL))
	})
	second.SetResumeState(restored)
	require.NoError(t, second.Crawl(srv.URL))

	var want []string
	for i := 3; i < chainLength; i++ {
		want = append(want, fmt.Sprintf("/p%d", i))
	}
	require.Equal(t, want, srv.takeHits(), "only the unfinished part of the chain is requested")
	mu.Lock()
	defer mu.Unlock()
	sort.Strings(results)
	require.Equal(t, want, results, "pages crawled before the interruption are not reported again")
}

func TestCheckpointWithoutResumeStateCrawlsFromTheStart(t *testing.T) {
	srv := newChainServer(t, "")
	crawler := newCheckpointCrawler(t, func(output.Result) {})
	crawler.SetResumeState(map[string]*common.SeedState{"http://other.example": {}})
	require.NoError(t, crawler.Crawl(srv.URL))
	hits := srv.takeHits()
	require.Len(t, hits, chainLength+1, "root and every page of the chain")
	checkpoint := crawler.Checkpoint()
	require.NotContains(t, checkpoint, srv.URL, "a finished seed is released")
	require.Contains(t, checkpoint, "http://other.example", "a seed that has not started keeps its state")
}

func TestCheckpointKeepsTheURLsOfFinishedSeeds(t *testing.T) {
	srv := newChainServer(t, "")
	first := newCheckpointCrawler(t, func(output.Result) {})
	require.NoError(t, first.Crawl(srv.URL))
	seen := first.FinishedVisited()
	require.Contains(t, seen, srv.URL+"/p3")
	require.Empty(t, first.Checkpoint())
	srv.takeHits()

	// a resumed run whose other seeds are still crawling does not request
	// what the finished seed already saw
	second := newCheckpointCrawler(t, func(output.Result) {})
	second.SetResumeVisited(seen)
	require.NoError(t, second.Crawl(srv.URL))
	require.Equal(t, []string{"/"}, srv.takeHits(), "only the seed is requested, its links are already seen")
}

func TestCheckpointNeverHoldsASeenURLWithoutItsRequest(t *testing.T) {
	srv := newChainServer(t, "")
	crawler := newCheckpointCrawler(t, func(output.Result) {})
	done := make(chan error, 1)
	go func() { done <- crawler.Crawl(srv.URL) }()

	pathIndex := func(url string) int {
		var n int
		if _, err := fmt.Sscanf(strings.TrimPrefix(url, srv.URL), "/p%d", &n); err != nil {
			return -1
		}
		return n
	}
	for running := true; running; {
		select {
		case err := <-done:
			require.NoError(t, err)
			running = false
		default:
		}
		for _, state := range crawler.Checkpoint() {
			latest := -1
			for _, url := range state.Visited {
				if n := pathIndex(url); n > latest {
					latest = n
				}
			}
			if latest < 0 || latest == chainLength-1 {
				continue
			}
			// the newest page seen is requested again on resume, unless it
			// was finished, and a finished page has found its successor
			var pending bool
			for _, r := range state.Pending {
				pending = pending || pathIndex(r.URL) == latest
			}
			require.True(t, pending, "p%d is seen but neither pending nor finished", latest)
		}
	}
}
