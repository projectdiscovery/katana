package standard

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/common"
	"github.com/projectdiscovery/katana/pkg/engine/parser"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/filters"
	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type trackedResponseBody struct {
	reader io.Reader
	read   int
	closed bool
}

func (b *trackedResponseBody) Read(p []byte) (int, error) {
	n, err := b.reader.Read(p)
	b.read += n
	return n, err
}

func (b *trackedResponseBody) Close() error {
	b.closed = true
	return nil
}

func newResponseTestCrawler(t *testing.T, transport http.RoundTripper, bodyReadSize int) (*Crawler, *common.CrawlSession) {
	t.Helper()
	filter, err := filters.NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	crawler := &Crawler{Shared: &common.Shared{
		Options: &types.CrawlerOptions{
			Options:      &types.Options{BodyReadSize: bodyReadSize},
			UniqueFilter: filter,
		},
	}}
	client := retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)
	client.HTTPClient.Transport = transport
	session := &common.CrawlSession{Ctx: context.Background(), HttpClient: client, Hostname: "shop.example"}
	return crawler, session
}

func TestMakeRequestParsesRepeatedServiceBody(t *testing.T) {
	body := `<html><body>help page</body></html>`
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Status:        "200 OK",
			Header:        http.Header{"Content-Type": {"text/html"}},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	})
	crawler, session := newResponseTestCrawler(t, transport, 1<<20)

	first, err := crawler.makeRequest(session, &navigation.Request{Method: http.MethodGet, URL: "http://shop.example/One.asmx"})
	require.NoError(t, err)
	require.NotNil(t, first.Resp)

	secondURL := "http://shop.example/Two.svc"
	second, err := crawler.makeRequest(session, &navigation.Request{Method: http.MethodGet, URL: secondURL})
	require.NoError(t, err)
	require.NotNil(t, second.Resp)

	requests := parser.NewResponseParser().ParseResponse(second)
	var got []string
	for _, request := range requests {
		got = append(got, request.URL)
	}
	require.Contains(t, got, secondURL+"?wsdl")
}

func TestMakeRequestClosesOriginalResponseBody(t *testing.T) {
	content := strings.Repeat("a", 128)
	body := &trackedResponseBody{reader: strings.NewReader(content)}
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Status:        "200 OK",
			Header:        http.Header{"Content-Type": {"text/html"}},
			Body:          body,
			ContentLength: int64(len(content)),
			Request:       req,
		}, nil
	})
	const bodyReadSize = 16
	crawler, session := newResponseTestCrawler(t, transport, bodyReadSize)

	_, err := crawler.makeRequest(session, &navigation.Request{Method: http.MethodGet, URL: "http://shop.example/"})
	require.NoError(t, err)
	require.True(t, body.closed, "the transport body must be closed")
	require.Equal(t, bodyReadSize, body.read, "the transport body must not be read past BodyReadSize")
}

func TestMakeRequestFiltersQueriedServiceBody(t *testing.T) {
	body := `<html><body>help page</body></html>`
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Status:        "200 OK",
			Header:        http.Header{"Content-Type": {"text/html"}},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
			Request:       req,
		}, nil
	})
	crawler, session := newResponseTestCrawler(t, transport, 1<<20)

	first, err := crawler.makeRequest(session, &navigation.Request{Method: http.MethodGet, URL: "http://shop.example/Orders.asmx?op=Get"})
	require.NoError(t, err)
	require.NotNil(t, first.Resp)

	second, err := crawler.makeRequest(session, &navigation.Request{Method: http.MethodGet, URL: "http://shop.example/Orders.asmx?op=List"})
	require.NoError(t, err)
	require.Nil(t, second.Resp)
}
