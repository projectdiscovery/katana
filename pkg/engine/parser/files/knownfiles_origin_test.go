package files

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// robots.txt and sitemap.xml live at the root of the origin, whatever path or
// query the seed URL has.
func TestKnownFilesAreRequestedAtTheOriginRoot(t *testing.T) {
	for _, seedPath := range []string{"/app/", "/app/page.html", "/?a=1", "/app?x=1#top"} {
		var mu sync.Mutex
		var paths []string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.RequestURI())
			mu.Unlock()
			http.NotFound(w, r)
		}))
		client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
		_, _ = New(client, "robotstxt,sitemapxml").RequestWithContext(context.Background(), ts.URL+seedPath)
		ts.Close()
		require.ElementsMatch(t, []string{"/robots.txt", "/sitemap.xml"}, paths, "seed %s", seedPath)
	}
}
