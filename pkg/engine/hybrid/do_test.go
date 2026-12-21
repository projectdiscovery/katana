package hybrid

import (
	"bytes"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod"
	"github.com/stretchr/testify/require"
)

// TestDoKeepsConsumingAfterSlowPage checks that links found by a page that
// loads for longer than the queue idle timeout are still crawled. The queue
// closes its channel after Options.Timeout seconds without items, which used to
// end the crawl while the slow page was still in flight.
func TestDoKeepsConsumingAfterSlowPage(t *testing.T) {
	for _, agents := range []int{1, 3} {
		t.Run(map[int]string{1: "single", 3: "agents"}[agents], func(t *testing.T) {
			opts := hookTestOptions(nil)
			opts.Timeout = 1
			opts.MaxDepth = 3
			options, err := types.NewCrawlerOptions(opts)
			require.NoError(t, err)
			t.Cleanup(func() { _ = options.Close() })
			shared, err := common.NewShared(options)
			require.NoError(t, err)

			c := &Crawler{Shared: shared}
			for i := 0; i < agents; i++ {
				c.agents = append(c.agents, &browserAgent{browser: &rod.Browser{}})
			}

			session, err := c.NewCrawlSessionWithURL("http://example.test/")
			require.NoError(t, err)
			defer session.CancelFunc()

			var mu sync.Mutex
			var visited []string
			pages := map[string]string{
				"/":     `<a href="/slow">slow</a>`,
				"/slow": `<a href="/next">next</a>`,
				"/next": ``,
			}
			doRequest := func(s *common.CrawlSession, req *navigation.Request) (*navigation.Response, error) {
				path := strings.TrimPrefix(req.URL, "http://example.test")
				mu.Lock()
				visited = append(visited, path)
				mu.Unlock()
				if path == "/slow" {
					time.Sleep(2500 * time.Millisecond)
				}
				body := pages[path]
				reader, _ := goquery.NewDocumentFromReader(bytes.NewReader([]byte(body)))
				httpReq, _ := http.NewRequest(http.MethodGet, req.URL, nil)
				return &navigation.Response{
					Resp:         &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/html"}}, Request: httpReq},
					Body:         body,
					Reader:       reader,
					StatusCode:   http.StatusOK,
					Depth:        req.Depth + 1,
					RootHostname: s.Hostname,
				}, nil
			}

			require.NoError(t, c.Do(session, doRequest))
			mu.Lock()
			defer mu.Unlock()
			require.Contains(t, visited, "/next", "link found by the slow page must be crawled; visited %v", visited)
		})
	}
}

type recordingWriter struct {
	mu      sync.Mutex
	results []*output.Result
}

func (w *recordingWriter) Close() error { return nil }
func (w *recordingWriter) Write(r *output.Result) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.results = append(w.results, r)
	return nil
}
func (w *recordingWriter) WriteErr(_ *output.Error) error { return nil }
func (w *recordingWriter) GetResultCount() int64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return int64(len(w.results))
}

func TestDoReportsWebSocketURLsWithoutRequesting(t *testing.T) {
	for _, agents := range []int{1, 3} {
		t.Run(map[int]string{1: "single", 3: "agents"}[agents], func(t *testing.T) {
			opts := hookTestOptions(nil)
			opts.Timeout = 1
			opts.MaxDepth = 2
			options, err := types.NewCrawlerOptions(opts)
			require.NoError(t, err)
			origWriter := options.OutputWriter
			writer := &recordingWriter{}
			options.OutputWriter = writer
			t.Cleanup(func() {
				_ = origWriter.Close()
				_ = options.Close()
			})

			shared, err := common.NewShared(options)
			require.NoError(t, err)
			shared.EnableCheckpoint()

			c := &Crawler{Shared: shared}
			for i := 0; i < agents; i++ {
				c.agents = append(c.agents, &browserAgent{browser: &rod.Browser{}})
			}

			session, err := c.NewCrawlSessionWithURL("http://example.test/")
			require.NoError(t, err)
			defer session.CancelFunc()

			session.Queue.Push(&navigation.Request{Method: http.MethodGet, URL: "wss://example.test/ws", Depth: 1}, 1)
			session.Queue.Push(&navigation.Request{Method: http.MethodGet, URL: "ws://other.test/ws", Depth: 1}, 1)

			var mu sync.Mutex
			var requested []string
			doRequest := func(s *common.CrawlSession, req *navigation.Request) (*navigation.Response, error) {
				mu.Lock()
				requested = append(requested, req.URL)
				mu.Unlock()
				httpReq, _ := http.NewRequest(http.MethodGet, req.URL, nil)
				reader, _ := goquery.NewDocumentFromReader(bytes.NewReader(nil))
				return &navigation.Response{
					Resp:         &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/html"}}, Request: httpReq},
					Reader:       reader,
					StatusCode:   http.StatusOK,
					Depth:        req.Depth + 1,
					RootHostname: s.Hostname,
				}, nil
			}

			require.NoError(t, c.Do(session, doRequest))

			mu.Lock()
			require.Equal(t, []string{"http://example.test/"}, requested)
			mu.Unlock()

			writer.mu.Lock()
			var written []string
			for _, r := range writer.results {
				written = append(written, r.Request.URL)
			}
			writer.mu.Unlock()
			require.ElementsMatch(t, []string{"http://example.test/", "wss://example.test/ws"}, written)

			pending, active := session.Queue.Snapshot()
			require.Empty(t, pending, "no requests should remain queued after the crawl")
			require.Empty(t, active, "finished requests should be released from the tracked queue")
			state := shared.Checkpoint()["http://example.test/"]
			require.NotNil(t, state)
			require.Empty(t, state.Pending, "a checkpoint should not report finished requests as pending")
		})
	}
}
