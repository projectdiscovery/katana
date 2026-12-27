package headless_test

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/internal/testutils/browserlimit"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/stretchr/testify/require"
)

// TestE2E_Crawl_AuthenticatesToUpstreamProxy runs the pure headless engine
// through a proxy that requires Basic auth: the -proxy URL credentials must
// answer the proxy's challenge or every navigation ends at its 407.
func TestE2E_Crawl_AuthenticatesToUpstreamProxy(t *testing.T) {
	t.Parallel()
	skipIfNoBrowser(t)
	browserPath, found := launcher.LookPath()
	if !found || browserPath == "" {
		t.Skip("chrome/chromium not found, skipping proxy auth crawl e2e")
	}
	browserlimit.Acquire(t)

	var targetSawHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetSawHits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>HEADLESS-PROXY-AUTH-OK</body></html>`))
	}))
	t.Cleanup(target.Close)

	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("crawluser:crawlsecret"))
	var authorized, unauthorized atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != want {
			w.Header().Set("Proxy-Authenticate", `Basic realm="katana-test"`)
			unauthorized.Add(1)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		authorized.Add(1)
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		outReq.Header = r.Header.Clone()
		outReq.Header.Del("Proxy-Authorization")
		outReq.Header.Del("Proxy-Connection")
		resp, err := http.DefaultTransport.RoundTrip(outReq)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxy.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	c, err := crawler.New(crawler.Options{
		Context:            ctx,
		MaxBrowsers:        1,
		MaxDepth:           1,
		MaxCrawlDuration:   time.Minute,
		PageMaxTimeout:     15 * time.Second,
		PageLoadStrategy:   "load",
		NoSandbox:          true,
		UseInstalledChrome: true,
		ChromiumPath:       browserPath,
		Proxy:              "http://crawluser:crawlsecret@" + strings.TrimPrefix(proxy.URL, "http://"),
		Logger:             slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})),
		ScopeValidator:     func(u string) bool { return strings.HasPrefix(u, target.URL) },
	})
	require.NoError(t, err)
	t.Cleanup(c.Close)

	require.NoError(t, c.Crawl(target.URL+"/"))
	t.Logf("authorized=%d unauthorized=%d target=%d", authorized.Load(), unauthorized.Load(), targetSawHits.Load())
	require.Positive(t, authorized.Load(), "proxy never saw an authorized request")
	require.Positive(t, targetSawHits.Load(), "target was never reached through the proxy")
}
