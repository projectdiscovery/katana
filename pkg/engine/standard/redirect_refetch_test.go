package standard

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/stretchr/testify/require"
)

// The client follows a redirect itself, so the target must not be requested a
// second time because its Location header was also queued. It is still reported.
func TestCrawlFetchesRedirectTargetOnce(t *testing.T) {
	var (
		mu       sync.Mutex
		hits     = map[string]int{}
		reported []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/old">old</a></body></html>`)
		case "/old":
			http.Redirect(w, r, "/new/", http.StatusFound)
		case "/new/":
			_, _ = fmt.Fprint(w, `<html><body><a href="deeper">deeper</a></body></html>`)
		default:
			_, _ = fmt.Fprintf(w, `<html><body>%s</body></html>`, r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)

	crawler := newTestCrawler(t, "", func(r output.Result) {
		mu.Lock()
		defer mu.Unlock()
		reported = append(reported, r.Request.URL)
	})
	t.Cleanup(func() { _ = crawler.Close() })
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, 1, hits["/new/"], "the redirect target is requested once")
	require.Contains(t, reported, srv.URL+"/new/", "the target is still reported")
	require.Equal(t, 1, hits["/new/deeper"], "and what it links to is still crawled")
}
