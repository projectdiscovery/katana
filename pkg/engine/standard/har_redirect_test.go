package standard

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

type harCrawlEntry struct {
	URL         string
	Status      int
	RedirectURL string
	Text        string
}

// crawlToHAR crawls a page that links to /start, which redirects to /final, and
// to /final itself, and returns what the HAR file holds.
func crawlToHAR(t *testing.T, order []string) []harCrawlEntry {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			body := "<html><body>"
			for _, p := range order {
				body += fmt.Sprintf(`<a href="%s">x</a>`, p)
			}
			_, _ = fmt.Fprint(w, body+"</body></html>")
		case "/start":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			_, _ = fmt.Fprint(w, `<html><body>the final page</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	harFile := filepath.Join(t.TempDir(), "out.har")
	opts := &types.Options{
		MaxDepth:     2,
		FieldScope:   "rdn",
		BodyReadSize: math.MaxInt,
		Timeout:      5,
		Retries:      1,
		Concurrency:  1,
		Parallelism:  1,
		RateLimit:    150,
		Strategy:     "breadth-first",
		Silent:       true,
		HARFile:      harFile,
	}
	options, err := types.NewCrawlerOptions(opts)
	require.NoError(t, err)
	crawler, err := New(options)
	require.NoError(t, err)
	require.NoError(t, crawler.Crawl(srv.URL))
	require.NoError(t, crawler.Close())
	require.NoError(t, options.Close())

	data, err := os.ReadFile(harFile)
	require.NoError(t, err)
	var har struct {
		Log struct {
			Entries []struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
				Response struct {
					Status      int    `json:"status"`
					RedirectURL string `json:"redirectURL"`
					Content     struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	require.NoError(t, json.Unmarshal(data, &har))
	var entries []harCrawlEntry
	for _, e := range har.Log.Entries {
		entries = append(entries, harCrawlEntry{
			URL:         e.Request.URL[len(srv.URL):],
			Status:      e.Response.Status,
			RedirectURL: e.Response.RedirectURL,
			Text:        e.Response.Content.Text,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].URL != entries[j].URL {
			return entries[i].URL < entries[j].URL
		}
		return entries[i].Status < entries[j].Status
	})
	return entries
}

// A page that links to a redirecting URL and to the redirect's target: the
// target is already queued, so the followed redirect is not reported as a
// result of its own, and the target's own fetch is a duplicate page. The HAR
// still holds the page once with its body, and the redirect's own answer.
func TestHARHoldsTheRedirectAndThePageItEndedOn(t *testing.T) {
	entries := crawlToHAR(t, []string{"/start", "/final"})
	var finals, starts []harCrawlEntry
	for _, e := range entries {
		switch e.URL {
		case "/final":
			finals = append(finals, e)
		case "/start":
			starts = append(starts, e)
		}
	}
	require.Len(t, finals, 1, "the page that was read is in the file once")
	require.Equal(t, http.StatusOK, finals[0].Status)
	require.Contains(t, finals[0].Text, "the final page")
	require.Len(t, starts, 1)
	require.Equal(t, http.StatusFound, starts[0].Status, "the redirect's own answer")
	require.Equal(t, "/final", starts[0].RedirectURL)
}

// The target fetched first is the page's entry, and the redirect that follows
// it adds no second copy of the page.
func TestHARHoldsThePageOnceWhenItIsFetchedFirst(t *testing.T) {
	entries := crawlToHAR(t, []string{"/final", "/start"})
	finals := 0
	for _, e := range entries {
		if e.URL == "/final" {
			finals++
			require.Contains(t, e.Text, "the final page")
		}
	}
	require.Equal(t, 1, finals)
}
