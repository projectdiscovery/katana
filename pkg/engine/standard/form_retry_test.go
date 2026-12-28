package standard

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// A form the crawl submits is a request with side effects. When the server
// answers it with a status it sends while it is briefly unable to serve, the
// submission has already been received, so -retry must not send it again.
func TestCrawlDoesNotSubmitAFormTwiceOnATransientStatus(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
	}{
		{name: "service unavailable", status: http.StatusServiceUnavailable},
		{name: "throttled", status: http.StatusTooManyRequests},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			submissions := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				if r.URL.Path == "/" {
					_, _ = fmt.Fprint(w, `<html><body>
						<form action="/profile" method="POST"><input type="text" name="name" value="a"></form>
					</body></html>`)
					return
				}
				if r.Method == http.MethodPost {
					mu.Lock()
					submissions++
					mu.Unlock()
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(tc.status)
					return
				}
				_, _ = fmt.Fprintf(w, `<html><body><h1>%s</h1></body></html>`, r.URL.Path)
			}))
			t.Cleanup(srv.Close)

			options, err := types.NewCrawlerOptions(&types.Options{
				MaxDepth:          2,
				FieldScope:        "rdn",
				BodyReadSize:      math.MaxInt,
				Timeout:           2,
				Retries:           2,
				Concurrency:       1,
				Parallelism:       1,
				RateLimit:         150,
				Strategy:          "breadth-first",
				Silent:            true,
				AutomaticFormFill: true,
				OnResult:          func(output.Result) {},
			})
			require.NoError(t, err)
			t.Cleanup(func() { _ = options.Close() })
			crawler, err := New(options)
			require.NoError(t, err)
			t.Cleanup(func() { _ = crawler.Close() })

			require.NoError(t, crawler.Crawl(srv.URL))

			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, 1, submissions, "a submitted form is sent once, whatever the status it got back")
		})
	}
}
