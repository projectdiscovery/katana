package common

import (
	"compress/gzip"
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/engine/parser"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
	"github.com/stretchr/testify/require"
)

// A user's Accept-Encoding must not reach a known file: with it set, net/http
// stops decoding and the cache would keep compressed bytes.
func TestKnownFilesDoNotCarryAcceptEncoding(t *testing.T) {
	// long enough for gzip to compress it: a short body is stored as it is
	robots := "User-agent: *\n" + strings.Repeat("# the same comment line again and again\n", 200) + "Disallow: /secret/\n"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/robots.txt" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			_, _ = w.Write([]byte(robots))
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = zw.Write([]byte(robots))
		_ = zw.Close()
	}))
	defer server.Close()

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()
	responseParser := parser.NewResponseParser()
	responseParser.InitWithOptions(&parser.Options{})
	scopeManager, err := scope.NewManager(nil, nil, "", true)
	require.NoError(t, err)
	shared, err := NewShared(&types.CrawlerOptions{
		Options:             &types.Options{MaxDepth: 3, Strategy: "depth-first", Timeout: 5, BodyReadSize: math.MaxInt, KnownFiles: "robotstxt"},
		OutputWriter:        &mockWriter{},
		UniqueFilter:        newMockFilter(),
		ScopeManager:        scopeManager,
		ExtensionsValidator: extensions.NewValidator(nil, nil, true),
		Dialer:              dialer,
		Parser:              responseParser,
	})
	require.NoError(t, err)
	shared.Headers = map[string]string{"accept-encoding": "gzip, deflate", "X-Crawl": "1"}

	requests, err := shared.KnownFiles.RequestWithContext(context.Background(), server.URL)
	require.NoError(t, err)
	require.Len(t, requests, 1)
	require.Equal(t, server.URL+"/secret/", requests[0].URL)
}
