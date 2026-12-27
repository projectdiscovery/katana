package common

import (
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/parser/files"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A seed the network policy denies is never requested, so its known files must
// not be requested either. The CLI filters seeds before the crawl, so this is
// the library entry point, which does not.
func TestCrawlSessionDoesNotReadKnownFilesOfADeniedSeed(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("User-agent: *\n"))
	}))
	defer seed.Close()

	seedURL, err := url.Parse(seed.URL)
	require.NoError(t, err)

	shared, _ := newTestShared(3)
	shared.Options.Options.Timeout = 5
	shared.Options.Options.BodyReadSize = math.MaxInt
	shared.Options.NetworkPolicy = newExcludePolicy(t, seedURL.Host)

	shared.KnownFiles = files.New(retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), "robotstxt")
	shared.KnownFiles.SetMaxBodySize(math.MaxInt)
	shared.KnownFiles.SetRequestLimiter(shared.waitKnownFilesSlot)

	session, err := shared.NewCrawlSessionWithURL(seed.URL)
	require.NoError(t, err)
	defer session.Close()

	mu.Lock()
	requested := append([]string(nil), paths...)
	mu.Unlock()
	require.Empty(t, requested, "a denied seed is not asked for its known files")
}
