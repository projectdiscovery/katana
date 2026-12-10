package hybrid

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// newDisabledRedirectsCrawler builds a crawler with redirects disabled before
// its options are constructed, as -dr does: the response parser is built there
// and then carries no Location parser.
func newDisabledRedirectsCrawler(t *testing.T, onResult func(output.Result)) *Crawler {
	t.Helper()
	if path, _ := launcher.LookPath(); path == "" {
		t.Skip("chrome/chromium not found, skipping browser test")
	}
	opts := hookTestOptions(onResult)
	opts.DisableRedirects = true
	options, err := types.NewCrawlerOptions(opts)
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { _ = crawler.Close() })
	return crawler
}

// visitTimer measures one URL's visit, from the BeforeNavigate hook to its
// result, so a slow browser start does not count against the visit.
type visitTimer struct {
	suffix string

	mu      sync.Mutex
	started time.Time
	took    time.Duration
}

func (v *visitTimer) hooks() *Hooks {
	return &Hooks{BeforeNavigate: func(_ context.Context, _ *rod.Page, req *navigation.Request) error {
		if strings.HasSuffix(req.URL, v.suffix) {
			v.mu.Lock()
			v.started = time.Now()
			v.mu.Unlock()
		}
		return nil
	}}
}

func (v *visitTimer) observe(r output.Result) {
	if r.Request == nil || !strings.HasSuffix(r.Request.URL, v.suffix) {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.started.IsZero() && v.took == 0 {
		v.took = time.Since(v.started)
	}
}

func (v *visitTimer) duration() time.Duration {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.took
}

// TestHybridDisabledRedirectIsReportedWithoutWaiting: with redirects disabled,
// a navigated URL that answers a redirect is reported as that redirect, and
// its target is requested by neither the browser nor the crawler. The visit
// must not wait out the page timeout on a request left paused (#2191).
func TestHybridDisabledRedirectIsReportedWithoutWaiting(t *testing.T) {
	var targetHits atomic.Int32
	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body><a href="/go">go</a></body></html>`)
		case "/go":
			w.Header().Set("Location", "/landing")
			w.WriteHeader(http.StatusFound)
		case "/landing":
			targetHits.Add(1)
			_, _ = fmt.Fprint(w, "<html><body>IN-SCOPE-LANDING</body></html>")
		}
	}))
	defer seed.Close()

	timer := &visitTimer{suffix: "/go"}
	sink := &resultSink{}
	crawler := newDisabledRedirectsCrawler(t, func(r output.Result) {
		timer.observe(r)
		sink.add(r)
	})
	crawler.Options.Options.MaxDepth = 3
	crawler.SetHooks(timer.hooks())

	require.NoError(t, crawler.Crawl(seed.URL+"/"))

	redirect, ok := sink.forURL(seed.URL + "/go")
	require.True(t, ok, "the redirect was not reported")
	require.Empty(t, redirect.Error, "the redirect was reported as a failed visit")
	require.NotNil(t, redirect.Response, "the redirect was reported without a response")
	require.Equal(t, http.StatusFound, redirect.Response.StatusCode)
	require.Equal(t, int32(0), targetHits.Load(), "the redirect's target was requested")

	timeout := time.Duration(crawler.Options.Options.Timeout) * time.Second
	require.Less(t, timer.duration(), timeout/2,
		"the redirect's visit waited on the page timeout (%s)", timeout)
}

// TestHybridDisabledRedirectOfASubresourceDoesNotHoldThePage: with redirects
// disabled, a script that answers a redirect is not followed, and the page
// that embeds it is still reported, without waiting out the page timeout.
func TestHybridDisabledRedirectOfASubresourceDoesNotHoldThePage(t *testing.T) {
	var targetHits atomic.Int32
	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<html><body>PAGE-WITH-SCRIPT<script src="/moved.js"></script></body></html>`)
		case "/moved.js":
			w.Header().Set("Location", "/script.js")
			w.WriteHeader(http.StatusFound)
		case "/script.js":
			targetHits.Add(1)
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = fmt.Fprint(w, `document.title = "followed";`)
		}
	}))
	defer seed.Close()

	timer := &visitTimer{suffix: "/"}
	sink := &resultSink{}
	crawler := newDisabledRedirectsCrawler(t, func(r output.Result) {
		timer.observe(r)
		sink.add(r)
	})
	crawler.SetHooks(timer.hooks())

	require.NoError(t, crawler.Crawl(seed.URL+"/"))

	page, ok := sink.forURL(seed.URL + "/")
	require.True(t, ok, "the page was not reported")
	require.Empty(t, page.Error, "the page was reported as a failed visit")
	require.NotNil(t, page.Response, "the page was reported without a response")
	require.Contains(t, page.Response.Body, "PAGE-WITH-SCRIPT")
	require.Equal(t, int32(0), targetHits.Load(), "the script's redirect was followed")

	timeout := time.Duration(crawler.Options.Options.Timeout) * time.Second
	require.Less(t, timer.duration(), timeout/2,
		"the page's visit waited on the page timeout (%s)", timeout)
}
