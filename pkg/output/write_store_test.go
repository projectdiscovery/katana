package output

import (
	"bytes"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

func TestWriteStoreFieldsSkipsFilteredResults(t *testing.T) {
	cases := map[string]Options{
		"extension filter": {ExtensionValidator: extensions.NewValidator(nil, []string{"png"}, true)},
		"filter condition": {OutputFilterCondition: "contains(endpoint, 'a.png')"},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			opts.StoreFields = "url"
			opts.StoreFieldDir = dir
			opts.FieldConfig = writeFieldConfig(t)
			opts.JSON = true
			if opts.ExtensionValidator == nil {
				opts.ExtensionValidator = extensions.NewValidator(nil, nil, true)
			}
			writer, err := New(opts)
			require.NoError(t, err)

			require.Error(t, writer.Write(&Result{Request: &navigation.Request{URL: "http://example.com/a.png"}}))
			require.NoError(t, writer.Write(&Result{Request: &navigation.Request{URL: "http://example.com/b.html"}}))

			data, err := os.ReadFile(filepath.Join(dir, "http_example.com_url.txt"))
			require.NoError(t, err)
			require.Equal(t, "http://example.com/b.html\n", string(data))
		})
	}
}

func TestWriteStoreFieldsKeepsUnfilteredResults(t *testing.T) {
	dir := t.TempDir()
	writer, err := New(Options{
		StoreFields:        "url",
		StoreFieldDir:      dir,
		FieldConfig:        writeFieldConfig(t),
		JSON:               true,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	require.NoError(t, writer.Write(&Result{Request: &navigation.Request{URL: "http://example.com/a.png"}}))
	data, err := os.ReadFile(filepath.Join(dir, "http_example.com_url.txt"))
	require.NoError(t, err)
	require.Equal(t, "http://example.com/a.png\n", string(data))
}

func storeWriter(t *testing.T) (Writer, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "responses")
	writer, err := New(Options{
		StoreResponse:      true,
		StoreResponseDir:   dir,
		JSON:               true,
		FieldConfig:        writeFieldConfig(t),
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	return writer, dir
}

func redirectedResult(requested, final string) *Result {
	var req *http.Request
	if final != "" {
		u, _ := url.Parse(final)
		req = &http.Request{URL: u}
	}
	return &Result{
		Request: &navigation.Request{URL: requested},
		Response: &navigation.Response{
			Resp: &http.Response{Status: "200 OK", Request: req},
			Raw:  "HTTP/1.1 200 OK",
		},
	}
}

func TestStoreResponseIndexListsTheStoredFile(t *testing.T) {
	writer, dir := storeWriter(t)
	result := redirectedResult("http://example.com/start", "http://example.com/final")
	require.NoError(t, writer.Write(result))

	index, err := os.ReadFile(filepath.Join(dir, indexFile))
	require.NoError(t, err)
	fields := strings.Fields(string(index))
	require.Len(t, fields, 4, string(index))
	require.Equal(t, "http://example.com/start", fields[1])
	indexed, err := filepath.Abs(fields[0])
	require.NoError(t, err)
	require.FileExists(t, indexed)
	require.Equal(t, result.Response.StoredResponsePath, indexed)
}

func TestStoreResponseWithoutRequestOnResponse(t *testing.T) {
	writer, dir := storeWriter(t)
	require.NotPanics(t, func() {
		require.NoError(t, writer.Write(redirectedResult("http://example.com/page", "")))
	})
	index, err := os.ReadFile(filepath.Join(dir, indexFile))
	require.NoError(t, err)
	require.Contains(t, string(index), "http://example.com/page")
}

func TestStoreResponseReportsIndexWriteError(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /dev/full")
	}
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("needs /dev/full")
	}
	writer, dir := storeWriter(t)
	index := filepath.Join(dir, indexFile)
	require.NoError(t, os.Remove(index))
	require.NoError(t, os.Symlink("/dev/full", index))

	err := writer.Write(redirectedResult("http://example.com/page", "http://example.com/page"))
	require.Error(t, err)
}

func TestStoreResponseDoesNotIndexFailedFlush(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /dev/full")
	}
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("needs /dev/full")
	}
	t.Run("failed flush", func(t *testing.T) {
		testStoreResponseFailedWrite(t, "HTTP/1.1 200 OK")
	})
	t.Run("failed write before close", func(t *testing.T) {
		testStoreResponseFailedWrite(t, strings.Repeat("x", 8192))
	})
}

func testStoreResponseFailedWrite(t *testing.T, rawResponse string) {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "responses")
	outputPath := filepath.Join(root, "output.jsonl")
	var warnings storeResponseWarnings
	logger := &gologger.Logger{}
	logger.SetWriter(&warnings)
	logger.SetFormatter(formatter.NewCLI(false))
	logger.SetMaxLevel(levels.LevelWarning)
	previous := gologger.DefaultLogger
	gologger.DefaultLogger = logger
	t.Cleanup(func() { gologger.DefaultLogger = previous })
	const requested = "http://example.com/page"
	responsePath := getResponseFileName(dir, "example.com", requested, "")
	require.NoError(t, os.Symlink("/dev/full", responsePath))

	writer, err := New(Options{
		StoreResponse:      true,
		StoreResponseDir:   dir,
		OutputFile:         outputPath,
		JSON:               true,
		FieldConfig:        writeFieldConfig(t),
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)
	result := redirectedResult(requested, "")
	result.Response.Raw = rawResponse
	writeErr := writer.Write(result)
	require.NoError(t, writer.Close())
	require.NoError(t, writeErr)
	data, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	require.Contains(t, string(data), requested)
	require.NotContains(t, string(data), "stored_response_path")
	require.Contains(t, warnings.String(), "Could not store response for "+requested)
	index, err := os.ReadFile(filepath.Join(dir, indexFile))
	require.NoError(t, err)
	require.Empty(t, index)
	require.Empty(t, result.Response.StoredResponsePath)
}

type storeResponseWarnings struct {
	bytes.Buffer
}

func (w *storeResponseWarnings) Write(data []byte, level levels.Level) {
	if level == levels.LevelWarning {
		_, _ = w.Buffer.Write(data)
	}
}

// A result whose template renders nothing is not written, so its fields are
// not stored either. With -sf url -ot '{{qurl}}', a URL without a query
// renders empty, and the URL must not appear in the field file.
func TestWriteStoreFieldsSkipsResultsWhoseTemplateRendersNothing(t *testing.T) {
	dir := t.TempDir()
	writer, err := New(Options{
		OutputTemplate:     "{{qurl}}",
		StoreFields:        "url",
		StoreFieldDir:      dir,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	require.Error(t, writer.Write(&Result{Request: &navigation.Request{URL: "http://example.com/page"}}))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries, "a result that renders nothing stores no field")

	require.NoError(t, writer.Write(&Result{Request: &navigation.Request{URL: "http://example.com/page?a=1"}}))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(filepath.Join(dir, "http_example.com_url.txt"))
	require.NoError(t, err)
	require.Equal(t, "http://example.com/page?a=1\n", string(data))
}

// a form without an action is posted to the URL of its own page
func TestStoreResponseKeepsThePageAFormIsPostedTo(t *testing.T) {
	writer, _ := storeWriter(t)
	store := func(method, body, raw string) string {
		result := redirectedResult("http://example.com/login", "")
		result.Request.Method, result.Request.Body = method, body
		result.Response.Raw = raw
		require.NoError(t, writer.Write(result))
		return result.Response.StoredResponsePath
	}
	page := store(http.MethodGet, "", "login form")
	answer := store(http.MethodPost, "user=a", "wrong password")

	require.Equal(t, getResponseHash("http://example.com/login")+".txt", filepath.Base(page), "a stored GET keeps its file name")
	require.NotEqual(t, page, answer)
	data, err := os.ReadFile(page)
	require.NoError(t, err)
	require.Contains(t, string(data), "login form")
	data, err = os.ReadFile(answer)
	require.NoError(t, err)
	require.Contains(t, string(data), "wrong password")
}
