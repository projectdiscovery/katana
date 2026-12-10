package common

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

func newTestWriter(t *testing.T) (output.Writer, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "out.jsonl")
	writer, err := output.New(output.Options{
		JSON:               true,
		OutputFile:         path,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	return writer, path
}

func readWritten(t *testing.T, path string) output.Result {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var written output.Result
	require.NoError(t, json.Unmarshal(data, &written))
	return written
}

// The standard engine reads at most -mrs bytes off the wire, so its response
// already carries the limit and the shared output path must leave it alone: the
// raw dump keeps the headers plus the whole body it was handed.
func TestStandardOutputLeavesResponseUntouched(t *testing.T) {
	writer, path := newTestWriter(t)
	shared := &Shared{Options: &types.CrawlerOptions{
		Options:      &types.Options{BodyReadSize: 200},
		OutputWriter: writer,
	}}

	body := strings.Repeat("b", 200)
	headers := "HTTP/1.1 200 OK\r\nContent-Length: 200\r\nContent-Type: text/html\r\n\r\n"
	raw := headers + body

	shared.Output(
		&navigation.Request{URL: "https://example.com/page", Method: http.MethodGet},
		&navigation.Response{
			Resp:       &http.Response{StatusCode: http.StatusOK, Header: http.Header{}},
			StatusCode: http.StatusOK,
			Body:       body,
			Raw:        raw,
		},
		nil,
	)
	require.NoError(t, writer.Close())

	written := readWritten(t, path)
	require.NotNil(t, written.Response)
	require.Len(t, written.Response.Body, 200)
	require.Equal(t, raw, written.Response.Raw, "the standard engine's raw dump must not be cut")
	require.Len(t, written.Response.Raw[len(headers):], 200, "the raw dump keeps the whole body it was handed")
}

// The browser engines are handed the body whole, so the browser output path
// applies -mrs to the body.
func TestBrowserOutputCapsResponseBodyAtMaxResponseSize(t *testing.T) {
	writer, path := newTestWriter(t)
	shared := &Shared{Options: &types.CrawlerOptions{
		Options:      &types.Options{BodyReadSize: 64},
		OutputWriter: writer,
	}}

	shared.OutputBrowserResponse(
		&navigation.Request{URL: "https://example.com/big", Method: http.MethodGet},
		&navigation.Response{
			Resp:       &http.Response{StatusCode: http.StatusOK, Header: http.Header{}},
			StatusCode: http.StatusOK,
			Body:       strings.Repeat("a", 4096),
		},
		nil,
	)
	require.NoError(t, writer.Close())

	written := readWritten(t, path)
	require.NotNil(t, written.Response)
	require.Len(t, written.Response.Body, 64, "the body written for a browser response must stop at -mrs")
}

// The caller keeps parsing the response after writing it, so the limit must not
// reach the caller's own result.
func TestBrowserOutputDoesNotMutateResultBody(t *testing.T) {
	writer, _ := newTestWriter(t)
	shared := &Shared{Options: &types.CrawlerOptions{
		Options:      &types.Options{BodyReadSize: 64},
		OutputWriter: writer,
	}}

	response := &navigation.Response{
		Resp:       &http.Response{StatusCode: http.StatusOK, Header: http.Header{}},
		StatusCode: http.StatusOK,
		Body:       strings.Repeat("a", 4096),
		Raw:        "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("a", 4096),
	}
	shared.OutputBrowserResponse(&navigation.Request{URL: "https://example.com/big", Method: http.MethodGet}, response, nil)
	require.NoError(t, writer.Close())

	require.Len(t, response.Body, 4096, "the crawler parses the response after writing it")
	require.Len(t, response.Raw, len("HTTP/1.1 200 OK\r\n\r\n")+4096)
}

// The standard engine reads an empty body when -mrs is zero, because a
// LimitReader of zero bytes reads nothing. The browser engines must write the
// same thing rather than fall back to the whole body, and the raw dump keeps its
// headers with no body behind them.
func TestBrowserOutputCapsBodyToNothingAtZeroMaxResponseSize(t *testing.T) {
	writer, path := newTestWriter(t)
	shared := &Shared{Options: &types.CrawlerOptions{
		Options:      &types.Options{BodyReadSize: 0},
		OutputWriter: writer,
	}}

	headers := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
	shared.OutputBrowserResponse(
		&navigation.Request{URL: "https://example.com/big", Method: http.MethodGet},
		&navigation.Response{
			Resp:       &http.Response{StatusCode: http.StatusOK, Header: http.Header{}},
			StatusCode: http.StatusOK,
			Body:       strings.Repeat("a", 4096),
			Raw:        headers + strings.Repeat("a", 4096),
		},
		nil,
	)
	require.NoError(t, writer.Close())

	written := readWritten(t, path)
	require.NotNil(t, written.Response)
	require.Empty(t, written.Response.Body, "-mrs 0 reads no body in the standard engine")
	require.Equal(t, headers, written.Response.Raw, "the raw dump keeps its headers and drops the body")
}

// The raw dump is headers plus body, so the cap is applied to its body part
// only: cutting the whole dump would lose body bytes by the size of the headers.
func TestBrowserOutputCapsOnlyTheBodyOfRawResponse(t *testing.T) {
	writer, path := newTestWriter(t)
	shared := &Shared{Options: &types.CrawlerOptions{
		Options:      &types.Options{BodyReadSize: 64},
		OutputWriter: writer,
	}}

	headers := "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nContent-Type: text/html\r\n\r\n"
	shared.OutputBrowserResponse(
		&navigation.Request{URL: "https://example.com/big", Method: http.MethodGet},
		&navigation.Response{
			Resp:       &http.Response{StatusCode: http.StatusOK, Header: http.Header{}},
			StatusCode: http.StatusOK,
			Body:       strings.Repeat("a", 4096),
			Raw:        headers + strings.Repeat("a", 4096),
		},
		nil,
	)
	require.NoError(t, writer.Close())

	written := readWritten(t, path)
	require.NotNil(t, written.Response)
	require.Equal(t, headers, written.Response.Raw[:len(headers)], "the headers stay whole")
	require.Len(t, written.Response.Raw[len(headers):], 64, "the raw body stops at -mrs, like the body field")
}
