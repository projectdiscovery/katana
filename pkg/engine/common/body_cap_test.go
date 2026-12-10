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

// The standard engine reads at most -mrs bytes off the wire. The browser
// engines are handed the body whole, so Output, the funnel the hybrid engine
// writes its browser responses through, has to apply the same limit.
func TestOutputCapsResponseBodyAtMaxResponseSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	writer, err := output.New(output.Options{
		JSON:               true,
		OutputFile:         path,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	shared := &Shared{Options: &types.CrawlerOptions{
		Options:      &types.Options{BodyReadSize: 64},
		OutputWriter: writer,
	}}
	shared.Output(
		&navigation.Request{URL: "https://example.com/big", Method: http.MethodGet},
		&navigation.Response{
			Resp:       &http.Response{StatusCode: http.StatusOK, Header: http.Header{}},
			StatusCode: http.StatusOK,
			Body:       strings.Repeat("a", 4096),
		},
		nil,
	)
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var written output.Result
	require.NoError(t, json.Unmarshal(data, &written))
	require.NotNil(t, written.Response)
	require.Len(t, written.Response.Body, 64, "the body written for a browser response must stop at -mrs")
}

// The caller keeps parsing the response after writing it, so the limit must not
// reach the caller's own result.
func TestOutputDoesNotMutateResultBody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	writer, err := output.New(output.Options{
		JSON:               true,
		OutputFile:         path,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	shared := &Shared{Options: &types.CrawlerOptions{
		Options:      &types.Options{BodyReadSize: 64},
		OutputWriter: writer,
	}}
	response := &navigation.Response{
		Resp:       &http.Response{StatusCode: http.StatusOK, Header: http.Header{}},
		StatusCode: http.StatusOK,
		Body:       strings.Repeat("a", 4096),
	}
	shared.Output(&navigation.Request{URL: "https://example.com/big", Method: http.MethodGet}, response, nil)
	require.NoError(t, writer.Close())

	require.Len(t, response.Body, 4096, "the crawler parses the response after writing it")
}

// The standard engine reads an empty body when -mrs is zero, because a
// LimitReader of zero bytes reads nothing. The browser engines must write the
// same thing rather than fall back to the whole body.
func TestOutputCapsBodyToNothingAtZeroMaxResponseSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	writer, err := output.New(output.Options{
		JSON:               true,
		OutputFile:         path,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	shared := &Shared{Options: &types.CrawlerOptions{
		Options:      &types.Options{BodyReadSize: 0},
		OutputWriter: writer,
	}}
	shared.Output(
		&navigation.Request{URL: "https://example.com/big", Method: http.MethodGet},
		&navigation.Response{
			Resp:       &http.Response{StatusCode: http.StatusOK, Header: http.Header{}},
			StatusCode: http.StatusOK,
			Body:       strings.Repeat("a", 4096),
			Raw:        "HTTP/1.1 200 OK\r\n\r\n" + strings.Repeat("a", 4096),
		},
		nil,
	)
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var written output.Result
	require.NoError(t, json.Unmarshal(data, &written))
	require.NotNil(t, written.Response)
	require.Empty(t, written.Response.Body, "-mrs 0 reads no body in the standard engine")
	require.Empty(t, written.Response.Raw, "-mrs 0 reads no raw response in the standard engine")
}

// The raw dump carries the body as well, so it is cut to the same limit and the
// output cannot carry the whole body inside the copy made to protect parsing.
func TestOutputCapsRawResponseAtMaxResponseSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	writer, err := output.New(output.Options{
		JSON:               true,
		OutputFile:         path,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	shared := &Shared{Options: &types.CrawlerOptions{
		Options:      &types.Options{BodyReadSize: 64},
		OutputWriter: writer,
	}}
	shared.Output(
		&navigation.Request{URL: "https://example.com/small", Method: http.MethodGet},
		&navigation.Response{
			Resp:       &http.Response{StatusCode: http.StatusOK, Header: http.Header{}},
			StatusCode: http.StatusOK,
			Body:       "small",
			Raw:        strings.Repeat("R", 4096),
		},
		nil,
	)
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var written output.Result
	require.NoError(t, json.Unmarshal(data, &written))
	require.NotNil(t, written.Response)
	require.Len(t, written.Response.Raw, 64, "the raw dump must stop at -mrs too")
}
