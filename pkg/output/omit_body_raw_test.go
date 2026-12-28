package output

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

// -ob is documented as omitting the response body from the jsonl output. The
// body is written twice: as the parsed field and inside the raw response
// dump. Omitting the field and leaving the dump is not an omission: the same
// bytes are still in the line.
func TestOmitBodyAlsoLeavesTheBodyOutOfTheRawDump(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "out.jsonl")
	writer, err := New(Options{
		JSON:               true,
		OmitBody:           true,
		OutputFile:         outFile,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	result := &Result{
		Request: &navigation.Request{URL: "http://example.com/p", Raw: "GET /p HTTP/1.1\r\nHost: example.com\r\n\r\n"},
		Response: &navigation.Response{
			Resp: &http.Response{StatusCode: http.StatusOK},
			Body: "<html>SECRETBODYMARKER</html>",
			Raw:  "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>SECRETBODYMARKER</html>",
		},
	}
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(outFile)
	require.NoError(t, err)
	require.NotContains(t, string(data), "SECRETBODYMARKER", "the body must not survive in the raw dump")
	require.Contains(t, string(data), "HTTP/1.1 200 OK", "the status line is not the body")
	require.Contains(t, string(data), "Content-Type: text/html", "the headers are not the body")
}

// The flag names the response body, so the request and its raw dump stay as
// they were (nuclei reads request.raw from the jsonl), and the response dump
// keeps the blank line that ends its head so it still parses as a response.
func TestOmitBodyKeepsTheRequestDumpAndTheResponseHead(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "out.jsonl")
	writer, err := New(Options{
		JSON:               true,
		OmitBody:           true,
		OutputFile:         outFile,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	result := &Result{
		Request: &navigation.Request{
			Method: "POST",
			URL:    "http://example.com/login",
			Body:   "user=formvalue",
			Raw:    "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=formvalue",
		},
		Response: &navigation.Response{
			Resp: &http.Response{StatusCode: http.StatusOK},
			Body: "ok",
			Raw:  "HTTP/1.1 200 OK\r\n\r\nok",
		},
	}
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(outFile)
	require.NoError(t, err)
	var line struct {
		Request struct {
			Body string `json:"body"`
			Raw  string `json:"raw"`
		} `json:"request"`
		Response struct {
			Body string `json:"body"`
			Raw  string `json:"raw"`
		} `json:"response"`
	}
	require.NoError(t, json.Unmarshal(bytes.TrimSpace(data), &line))
	require.Equal(t, "POST /login HTTP/1.1\r\nHost: example.com\r\n\r\nuser=formvalue", line.Request.Raw, "the flag names the response body, so the request dump stays")
	require.Equal(t, "HTTP/1.1 200 OK\r\n\r\n", line.Response.Raw, "the response head keeps its terminator")
	resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(line.Response.Raw)), nil)
	require.NoError(t, err, "the cut response dump still parses")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "user=formvalue", line.Request.Body, "the flag names the response body, so the request field stays")
	require.Empty(t, line.Response.Body)
}

// The caller still parses the response after it is written, so the omission
// stays on the copy that is written and never on the result itself.
func TestOmitBodyDoesNotTruncateTheCallersRawDump(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "out.jsonl")
	writer, err := New(Options{
		JSON:               true,
		OmitBody:           true,
		OutputFile:         outFile,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	raw := "HTTP/1.1 200 OK\r\n\r\n<html>keep</html>"
	result := &Result{
		Request:  &navigation.Request{URL: "http://example.com/p"},
		Response: &navigation.Response{Resp: &http.Response{StatusCode: http.StatusOK}, Body: "<html>keep</html>", Raw: raw},
	}
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	require.Equal(t, raw, result.Response.Raw)
	require.Equal(t, "<html>keep</html>", result.Response.Body)
}
