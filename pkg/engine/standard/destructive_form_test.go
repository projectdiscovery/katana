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

// A crawl that fills forms must not submit one whose target the destructive
// gate refuses, which is what the headless engine already does. The benign
// form's submission proves the crawl was filling forms at all, so a missing
// destructive POST means the gate skipped it and not that nothing ran.
func TestCrawlSkipsDestructiveFormSubmission(t *testing.T) {
	for _, tc := range []struct {
		name             string
		allowDestructive bool
		wantDestructive  int
	}{
		{name: "gate on", allowDestructive: false, wantDestructive: 0},
		{name: "allow destructive actions", allowDestructive: true, wantDestructive: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			posts := map[string]int{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				if r.Method == http.MethodPost {
					posts[r.URL.Path]++
				}
				mu.Unlock()
				w.Header().Set("Content-Type", "text/html")
				if r.URL.Path == "/" {
					_, _ = fmt.Fprint(w, `<html><body>
						<form action="/account/delete" method="POST"><input type="text" name="confirm" value="yes"></form>
						<form action="/profile" method="POST"><input type="text" name="name" value="a"></form>
					</body></html>`)
					return
				}
				_, _ = fmt.Fprintf(w, `<html><body><h1>%s</h1></body></html>`, r.URL.Path)
			}))
			t.Cleanup(srv.Close)

			options, err := types.NewCrawlerOptions(&types.Options{
				MaxDepth:                2,
				FieldScope:              "rdn",
				BodyReadSize:            math.MaxInt,
				Timeout:                 2,
				Retries:                 1,
				Concurrency:             1,
				Parallelism:             1,
				RateLimit:               150,
				Strategy:                "breadth-first",
				Silent:                  true,
				AutomaticFormFill:       true,
				AllowDestructiveActions: tc.allowDestructive,
				OnResult:                func(output.Result) {},
			})
			require.NoError(t, err)
			t.Cleanup(func() { _ = options.Close() })
			crawler, err := New(options)
			require.NoError(t, err)
			t.Cleanup(func() { _ = crawler.Close() })

			require.NoError(t, crawler.Crawl(srv.URL))

			mu.Lock()
			defer mu.Unlock()
			require.Equal(t, 1, posts["/profile"], "the benign form is submitted, so the crawl was filling forms")
			require.Equal(t, tc.wantDestructive, posts["/account/delete"],
				"the destructive form is submitted only when destructive actions are allowed")
		})
	}
}
