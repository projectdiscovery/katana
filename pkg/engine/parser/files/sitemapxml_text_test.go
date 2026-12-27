package files

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

func textSitemapLocs(t *testing.T, body []byte) []string {
	t.Helper()
	sitemap, err := parseReader(bytes.NewReader(body))
	require.NoError(t, err)
	var locs []string
	for _, u := range sitemap.URLs {
		locs = append(locs, u.Loc)
	}
	return locs
}

func TestTextSitemapKeepsURLsBeforeOverlongLine(t *testing.T) {
	body := "http://a.test/one\n" + strings.Repeat("x", 2<<20) + "\nhttp://a.test/two\n"
	require.Equal(t, []string{"http://a.test/one", "http://a.test/two"}, textSitemapLocs(t, []byte(body)))
}

func TestTextSitemapSchemeIsCaseInsensitive(t *testing.T) {
	body := "HTTP://a.test/one\nHttps://a.test/two\nftp://a.test/three\n"
	require.Equal(t, []string{"HTTP://a.test/one", "Https://a.test/two"}, textSitemapLocs(t, []byte(body)))
}

func TestTextSitemapDropsLineCutByTheSizeCap(t *testing.T) {
	line := "http://a.test/page\n"
	body := strings.Repeat(line, maxSitemapSize/len(line)+10)
	locs := textSitemapLocs(t, []byte(body))
	require.NotEmpty(t, locs)
	for _, loc := range locs {
		require.Equal(t, "http://a.test/page", loc)
	}
}

// failingReader serves data, then fails like a connection that drops mid body.
type failingReader struct {
	data []byte
}

func (f *failingReader) Read(p []byte) (int, error) {
	if len(f.data) == 0 {
		return 0, errors.New("connection reset")
	}
	n := copy(p, f.data)
	f.data = f.data[n:]
	return n, nil
}

func TestTextSitemapKeepsCompletedURLsAfterReadFailure(t *testing.T) {
	// the last line was cut by the failure, so it is not a URL of the file
	sitemap, err := parseReader(&failingReader{data: []byte("http://a.test/one\nhttp://a.test/two\nhttp://a.test/thr")})
	require.NoError(t, err)
	require.Len(t, sitemap.URLs, 2)
	require.Equal(t, "http://a.test/two", sitemap.URLs[1].Loc)
}

func TestTextSitemapKeepsFinalLineWithoutNewlineAtEOF(t *testing.T) {
	require.Equal(t, []string{"http://a.test/one", "http://a.test/two"}, textSitemapLocs(t, []byte("http://a.test/one\nhttp://a.test/two")))
}

func TestTextSitemapKeepsFinalURLEndingExactlyAtTheCap(t *testing.T) {
	const last = "http://a.test/last"
	line := "http://a.test/page\n"
	prefix := strings.Repeat(line, (maxSitemapSize-len(last))/len(line))
	// pad with a comment line so the body is exactly the cap
	pad := maxSitemapSize - len(prefix) - len(last)
	body := prefix + strings.Repeat("#", pad-1) + "\n" + last
	require.Len(t, body, maxSitemapSize)
	locs := textSitemapLocs(t, []byte(body))
	require.Equal(t, last, locs[len(locs)-1])

	// one more byte means the last line is only part of a URL
	locs = textSitemapLocs(t, []byte(body+"x"))
	require.Equal(t, "http://a.test/page", locs[len(locs)-1])
}

// The crawler reads one byte past the cap too, so a URL line the cap cut is
// dropped instead of being kept as a shorter URL.
func TestTextSitemapCrawlerDropsLineCutByTheSizeCap(t *testing.T) {
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		_, _ = fmt.Fprint(w, body)
	}))
	defer server.Close()

	good := server.URL + "/good\n"
	tail := server.URL + "/cut"
	fillerLen := maxSitemapSize - len(good) - len(tail)
	require.Positive(t, fillerLen)
	body = good + strings.Repeat("#", fillerLen) + "\n" + tail
	require.Equal(t, maxSitemapSize+1, len(body))
	truncated := tail[:len(tail)-1]

	opts := retryablehttp.DefaultOptionsSingle
	opts.RetryMax = 0
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, opts)
	requests, err := New(client, "sitemapxml").RequestWithContext(context.Background(), server.URL)
	require.NoError(t, err)

	var urls []string
	for _, request := range requests {
		urls = append(urls, request.URL)
	}
	require.Contains(t, urls, server.URL+"/good")
	require.NotContains(t, urls, truncated, "a URL cut by the size cap was kept")
}

// A body that fails partway still yields the URLs that ended before the cut,
// and not the unfinished last line.
func TestTextSitemapCrawlerKeepsCompletedURLsAfterReadFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/sitemap.xml" {
			http.NotFound(w, r)
			return
		}
		conn, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprint(buffered, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\nConnection: close\r\n\r\n")
		_, _ = fmt.Fprint(buffered, "http://a.test/one\nhttp://a.test/thr")
		_ = buffered.Flush()
	}))
	defer server.Close()

	opts := retryablehttp.DefaultOptionsSingle
	opts.RetryMax = 0
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, opts)
	requests, err := New(client, "sitemapxml").RequestWithContext(context.Background(), server.URL)
	require.NoError(t, err)
	require.Len(t, requests, 1)
	require.Equal(t, "http://a.test/one", requests[0].URL)
}
