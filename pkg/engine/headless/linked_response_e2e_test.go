package headless_test

//nolint:depguard // the package's tests import katana, testify and rod, which depguard's default list does not allow
import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

const (
	fieldScopeFQDN     = "fqdn"
	strategyDepthFirst = "depth-first"
)

// linkedSite serves a small site and counts the requests of each path: "/"
// links to "/a" and "/b", and "/a" links to "/b" and "/c".
func linkedSite(t *testing.T, served map[string]int, lock *sync.Mutex) *httptest.Server {
	t.Helper()

	links := map[string]string{
		"/":  `<a href="/a">a</a> <a href="/b">b</a>`,
		"/a": `<a href="/b">b</a> <a href="/c">c</a>`,
	}
	site := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		lock.Lock()
		served[req.URL.Path]++
		lock.Unlock()

		writer.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(writer, "<html><body>%s</body></html>", links[req.URL.Path])
	}))
	t.Cleanup(site.Close)

	return site
}

// TestLinkedPageRowHasResponse crawls a page whose links the browser follows.
// A URL found as a link and fetched later gets one row with its response and
// timestamp; a URL found but never fetched gets one row without a response.
//
//nolint:paralleltest // drives a real browser
func TestLinkedPageRowHasResponse(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var lock sync.Mutex

	served := map[string]int{}
	rows := map[string][]output.Result{}
	site := linkedSite(t, served, &lock)

	//nolint:exhaustruct,exhaustruct_v5 // only the options under test matter
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:          1,
		FieldScope:        fieldScopeFQDN,
		BodyReadSize:      math.MaxInt,
		Timeout:           int(pageWait / time.Second),
		Concurrency:       1,
		Parallelism:       1,
		RateLimit:         150,
		Strategy:          strategyDepthFirst,
		Headless:          true,
		HeadlessNoSandbox: true,
		Silent:            true,
		OnResult: func(res output.Result) {
			lock.Lock()
			defer lock.Unlock()

			rows[res.Request.URL] = append(rows[res.Request.URL], res)
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := headless.New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	require.NoError(t, crawler.Crawl(site.URL+"/"))

	lock.Lock()
	defer lock.Unlock()

	for _, path := range []string{"/", "/a", "/b"} {
		require.Positive(t, served[path], "%s was not fetched, served=%v", path, served)
		got := rows[site.URL+path]
		require.Len(t, got, 1, "%s: want one row", path)
		require.NotNil(t, got[0].Response, "%s was fetched, but its row has no response", path)
		require.False(t, got[0].Timestamp.IsZero(), "%s was fetched, but its row has no timestamp", path)
	}

	require.Zero(t, served["/c"], "/c is past -d 1")

	got := rows[site.URL+"/c"]
	require.Len(t, got, 1, "/c was found but not fetched: want one row")
	require.Nil(t, got[0].Response)
}

// TestCloseFromOnResultDoesNotHang verifies that calling Headless.Close from a
// library Options.OnResult callback does not deadlock shutdown or panic when
// Crawl unwinds.
//
//nolint:paralleltest // drives a real browser
func TestCloseFromOnResultDoesNotHang(t *testing.T) {
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}

	var lock sync.Mutex
	served := map[string]int{}
	site := linkedSite(t, served, &lock)

	var crawler *headless.Headless
	var callbackMu sync.Mutex
	var closeOnce sync.Once
	var inCallback atomic.Int32
	var maxDepth atomic.Int32
	closeDone := make(chan struct{})

	//nolint:exhaustruct,exhaustruct_v5 // only the options under test matter
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:          1,
		FieldScope:        fieldScopeFQDN,
		BodyReadSize:      math.MaxInt,
		Timeout:           int(pageWait / time.Second),
		Concurrency:       1,
		Parallelism:       1,
		RateLimit:         150,
		Strategy:          strategyDepthFirst,
		Headless:          true,
		HeadlessNoSandbox: true,
		Silent:            true,
		OnResult: func(_ output.Result) {
			depth := inCallback.Add(1)
			if depth > maxDepth.Load() {
				maxDepth.Store(depth)
			}
			defer inCallback.Add(-1)

			callbackMu.Lock()
			defer callbackMu.Unlock()

			closeOnce.Do(func() {
				_ = crawler.Close()
				close(closeDone)
			})
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err = headless.New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })

	crawlDone := make(chan struct{})
	go func() {
		defer close(crawlDone)
		_ = crawler.Crawl(site.URL + "/")
	}()

	// The first deadline covers the crawl reaching its first result, which now
	// includes a page the crawl is allowed to spend the whole page budget on;
	// the close itself is judged by the second deadline below.
	select {
	case <-closeDone:
	case <-time.After(pageWait + 5*time.Second):
		t.Fatal("Headless.Close hung when called from OnResult")
	}

	select {
	case <-crawlDone:
	case <-time.After(15 * time.Second):
		t.Fatal("Headless.Crawl hung after Close was called from OnResult")
	}

	require.Equal(t, int32(1), maxDepth.Load(), "Close from OnResult must not re-enter OnResult")
}
