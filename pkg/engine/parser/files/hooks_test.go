package files

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A known file is a request to the target like any other: it carries what the
// crawl sends on every request, so a site that serves robots.txt only to a
// client with the crawl's credentials still gives it the file.
func TestKnownFilesCarryTheRequestDecorator(t *testing.T) {
	var sawHeader atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/robots.txt" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("X-Crawl-Key") != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		sawHeader.Store(true)
		_, _ = w.Write([]byte("User-agent: *\nDisallow: /private/\n"))
	}))
	defer server.Close()

	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	known := New(client, "robotstxt")
	known.SetRequestDecorator(func(req *retryablehttp.Request) {
		req.Header.Set("X-Crawl-Key", "secret")
	})

	requests, err := known.RequestWithContext(context.Background(), server.URL)
	require.NoError(t, err)
	require.True(t, sawHeader.Load(), "the decorator's header did not reach the known-file request")
	require.Len(t, requests, 1)
	require.Equal(t, server.URL+"/private/", requests[0].URL)
}

// A host that throttles a known file is reported to the crawl, so its pacing
// applies to the rest of the known files and to the pages after them.
func TestKnownFilesReportThrottledResponses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer server.Close()

	opts := retryablehttp.DefaultOptionsSingle
	opts.RetryMax = 0
	client := retryablehttp.NewClient(opts)
	known := New(client, "robotstxt")

	var seen atomic.Int32
	var gotStatus int
	var gotWait time.Duration
	known.SetResponseObserver(func(resp *http.Response) {
		seen.Add(1)
		gotStatus = resp.StatusCode
		if value := resp.Header.Get("Retry-After"); value != "" {
			gotWait = 2 * time.Second
		}
	})

	_, err := known.RequestWithContext(context.Background(), server.URL)
	require.NoError(t, err)
	require.EqualValues(t, 1, seen.Load(), "the response was not reported to the crawl")
	require.Equal(t, http.StatusTooManyRequests, gotStatus)
	require.Equal(t, 2*time.Second, gotWait)
}

// Every known-file crawler reports its responses, not only robots.txt: the
// .DS_Store, well-known and llms.txt fetches go through the same hook.
func TestKnownFileFetchesReportTheirResponses(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	opts := retryablehttp.DefaultOptionsSingle
	opts.RetryMax = 0
	client := retryablehttp.NewClient(opts)
	known := New(client, "dsstore")
	var seen atomic.Int32
	known.SetResponseObserver(func(resp *http.Response) { seen.Add(1) })

	_, err := known.RequestWithContext(context.Background(), server.URL)
	require.NoError(t, err)
	require.Greater(t, seen.Load(), int32(0), "the fetch of a folder's .DS_Store did not report its response")
}
