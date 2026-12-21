package standard

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
)

// -mrs is a byte count and a page is UTF-8: reading exactly -mrs bytes off the
// wire can stop inside a multi-byte character, and the JSON writer replaces the
// half it got, so the last character of a capped page changes.
func TestCrawledBodyStaysValidUTF8WhenTheReadLimitSplitsACharacter(t *testing.T) {
	// the limit falls inside the two bytes of "é"
	const body = `<html><body><p>aaaaaaaaa` + "é" + `bbbb</p></body></html>`
	limit := strings.Index(body, "é") + 1

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)

	var mu sync.Mutex
	var results []output.Result
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:     1,
		FieldScope:   "rdn",
		BodyReadSize: limit,
		Timeout:      5,
		Retries:      1,
		Concurrency:  1,
		Parallelism:  1,
		RateLimit:    150,
		Strategy:     "breadth-first",
		Silent:       true,
		OnResult: func(r output.Result) {
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, results, "the page is reported")
	var bodies []string
	for _, result := range results {
		if result.Response == nil {
			continue
		}
		require.True(t, utf8.ValidString(result.Response.Body),
			"a body read to a byte limit must stay valid UTF-8: %q", result.Response.Body)
		bodies = append(bodies, result.Response.Body)
	}
	require.NotEmpty(t, bodies, "the page is reported with a response")
	require.Contains(t, bodies, "<html><body><p>aaaaaaaaa",
		"the capped body is the bytes that were read, without the torn character")
}

// A page that declares a one-byte charset keeps its last character when the
// read limit lands right after it: 0xe9 is "é" in latin-1, not half of a UTF-8
// character, and trimming it would lose the last character of the page.
func TestCrawledBodyKeepsADeclaredCharsetsLastCharacter(t *testing.T) {
	const prefix = `<html><body><p>caf`
	body := prefix + "\xe9" + `</p></body></html>`
	limit := len(prefix) + 1

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	var mu sync.Mutex
	var results []output.Result
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:     1,
		FieldScope:   "rdn",
		BodyReadSize: limit,
		Timeout:      5,
		Retries:      1,
		Concurrency:  1,
		Parallelism:  1,
		RateLimit:    150,
		Strategy:     "breadth-first",
		Silent:       true,
		OnResult: func(r output.Result) {
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, results, "the page is reported")
	kept := false
	for _, result := range results {
		if result.Response != nil && strings.Contains(result.Response.Body, "café") {
			kept = true
		}
	}
	require.True(t, kept, "the last character of the declared charset was dropped")
}

// A UTF-8 page served with a legacy latin-1 label still ends inside a
// character when -mrs cuts it there. The bytes before the torn tail are valid
// UTF-8, so the torn byte goes and the reported body stays valid UTF-8.
func TestCrawledUTF8BodyDropsATornTailWithALegacyLabel(t *testing.T) {
	const prefix = `<html><body><p>caf`
	const middle = "\xc3\xa9</p><p>"
	const valid = prefix + middle
	body := valid + "\xc3\xa0b</p></body></html>"
	limit := len(valid) + 1

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	var mu sync.Mutex
	var results []output.Result
	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:     1,
		FieldScope:   "rdn",
		BodyReadSize: limit,
		Timeout:      5,
		Retries:      1,
		Concurrency:  1,
		Parallelism:  1,
		RateLimit:    150,
		Strategy:     "breadth-first",
		Silent:       true,
		OnResult: func(r output.Result) {
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })
	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	require.NoError(t, crawler.Crawl(srv.URL))

	mu.Lock()
	defer mu.Unlock()
	require.NotEmpty(t, results, "the page is reported")
	var bodies []string
	for _, result := range results {
		if result.Response == nil {
			continue
		}
		require.True(t, utf8.ValidString(result.Response.Body),
			"a labeled UTF-8 body cut by the limit must stay valid UTF-8: %q", result.Response.Body)
		bodies = append(bodies, result.Response.Body)
	}
	require.NotEmpty(t, bodies, "the page is reported with a response")
	require.Contains(t, bodies, valid,
		"the capped body is the bytes that were read, without the torn character")
}
