package standard

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Bot protection that answers with a 200 status is still an interstitial rather
// than the page that was asked for: the URL is reported and what the challenge
// page links to is not followed.
func TestCrawlDoesNotFollowAChallengePage(t *testing.T) {
	var mu sync.Mutex
	var fetched []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fetched = append(fetched, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/guarded">guarded</a></body></html>`)
		case "/guarded":
			w.Header().Set("Cf-Mitigated", "challenge")
			_, _ = fmt.Fprint(w, `<html><head><title>Just a moment...</title></head><body>`+
				`<script>window._cf_chl_opt={}</script><a href="/from-challenge">next</a></body></html>`)
		default:
			_, _ = fmt.Fprint(w, `<html><body>real page</body></html>`)
		}
	}))
	t.Cleanup(srv.Close)

	crawlFetched(t, srv, 3)

	mu.Lock()
	defer mu.Unlock()
	require.Equal(t, []string{"/", "/guarded"}, fetched,
		"the guarded URL is reported and the challenge page's link is not followed")
}
