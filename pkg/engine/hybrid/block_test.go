package hybrid

import (
	"bytes"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod"
	"github.com/stretchr/testify/require"
)

// TestVisitCallsOnBlocked drives Do with a stubbed page fetch (no browser):
// a main document rejected by bot protection calls OnBlocked once for its
// host, and its links are not followed.
func TestVisitCallsOnBlocked(t *testing.T) {
	var mu sync.Mutex
	var blocked []types.BlockedHost
	opts := hookTestOptions(nil)
	opts.MaxDepth = 3
	opts.OnBlocked = func(b types.BlockedHost) {
		mu.Lock()
		blocked = append(blocked, b)
		mu.Unlock()
	}
	options, err := types.NewCrawlerOptions(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	shared, err := common.NewShared(options)
	require.NoError(t, err)

	c := &Crawler{Shared: shared}
	c.agents = append(c.agents, &browserAgent{browser: &rod.Browser{}})

	session, err := c.NewCrawlSessionWithURL("http://example.test/")
	require.NoError(t, err)
	defer session.CancelFunc()

	var visited []string
	doRequest := func(s *common.CrawlSession, req *navigation.Request) (*navigation.Response, error) {
		mu.Lock()
		visited = append(visited, strings.TrimPrefix(req.URL, "http://example.test"))
		mu.Unlock()
		body := `<html><a href="/next">next</a></html>`
		reader, _ := goquery.NewDocumentFromReader(bytes.NewReader([]byte(body)))
		httpReq, _ := http.NewRequest(http.MethodGet, req.URL, nil)
		return &navigation.Response{
			Resp: &http.Response{
				StatusCode: http.StatusForbidden,
				// as the browser reports it over HTTP/2: lower case
				Header:  http.Header{"cf-mitigated": {"challenge"}},
				Request: httpReq,
			},
			Body:         body,
			Reader:       reader,
			StatusCode:   http.StatusForbidden,
			Depth:        req.Depth + 1,
			RootHostname: s.Hostname,
		}, nil
	}

	require.NoError(t, c.Do(session, doRequest))
	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []types.BlockedHost{{Host: "example.test", Protection: "Cloudflare challenge", URL: "http://example.test/"}}, blocked)
	require.NotContains(t, visited, "/next", "links of a blocked page are not followed")
}
