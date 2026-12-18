package common

import (
	"bytes"
	"io"
	"math"
	"net/http"
	"testing"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/engine/parser"
	"github.com/projectdiscovery/katana/pkg/engine/parser/files"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

type knownFilesRoundTrip func(*http.Request) (*http.Response, error)

func (f knownFilesRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

// A rate-limited known-file wait must not eat the crawl duration: -ct starts
// when the crawl itself starts, not while known files are being read.
func TestCrawlDurationStartsAfterKnownFiles(t *testing.T) {
	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	responseParser := parser.NewResponseParser()
	responseParser.InitWithOptions(&parser.Options{})

	scopeManager, err := scope.NewManager(nil, nil, "", true)
	require.NoError(t, err)

	options := &types.CrawlerOptions{
		Options: &types.Options{
			MaxDepth:      3,
			Strategy:      "depth-first",
			Timeout:       5,
			BodyReadSize:  math.MaxInt,
			Delay:         1,
			CrawlDuration: 500 * time.Millisecond,
		},
		OutputWriter:        &mockWriter{},
		UniqueFilter:        newMockFilter(),
		ScopeManager:        scopeManager,
		ExtensionsValidator: extensions.NewValidator(nil, nil, true),
		Dialer:              dialer,
		Parser:              responseParser,
	}
	shared, err := NewShared(options)
	require.NoError(t, err)

	clientOpts := retryablehttp.DefaultOptionsSingle
	clientOpts.WrapTransport = func(http.RoundTripper) http.RoundTripper {
		return knownFilesRoundTrip(func(req *http.Request) (*http.Response, error) {
			body := []byte("not found")
			status := http.StatusNotFound
			if req.URL.Path == "/robots.txt" {
				body = []byte("User-agent: *\nSitemap: http://example.com/sitemap.xml\n")
				status = http.StatusOK
			}
			return &http.Response{
				StatusCode:    status,
				Status:        http.StatusText(status),
				Header:        make(http.Header),
				Body:          io.NopCloser(bytes.NewReader(body)),
				ContentLength: int64(len(body)),
				Request:       req,
			}, nil
		})
	}
	shared.KnownFiles = files.New(retryablehttp.NewClient(clientOpts), "robotstxt")
	shared.KnownFiles.SetMaxBodySize(math.MaxInt)
	shared.KnownFiles.SetRequestLimiter(shared.waitKnownFilesSlot)

	start := time.Now()
	session, err := shared.NewCrawlSessionWithURL("http://example.com/")
	require.NoError(t, err)
	defer session.Close()
	require.GreaterOrEqual(t, time.Since(start), time.Second, "the referenced sitemap waited out the limiter")
	require.NoError(t, session.Ctx.Err(), "known file discovery must not spend the crawl duration")
}
