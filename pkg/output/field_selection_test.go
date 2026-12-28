package output

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

// trackedWriter closes the writer once and remembers it, so a test can read
// what Close reports and still leave no file open for the temporary directory
// to trip over.
type trackedWriter struct {
	*StandardWriter
	closed bool
}

func (w *trackedWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	return w.StandardWriter.Close()
}

func fieldSelectionWriter(t *testing.T, options Options) (*trackedWriter, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "out.txt")
	options.OutputFile = path
	options.FieldConfig = writeFieldConfig(t)
	options.ExtensionValidator = extensions.NewValidator(nil, nil, true)
	w, err := New(options)
	require.NoError(t, err)
	writer := &trackedWriter{StandardWriter: w.(*StandardWriter)}
	t.Cleanup(func() { _ = writer.Close() })
	return writer, path
}

func queriedResult(url string) *Result {
	return &Result{
		Request:  &navigation.Request{URL: url, Method: http.MethodGet},
		Response: &navigation.Response{Resp: &http.Response{StatusCode: http.StatusOK}},
	}
}

// -eof names a field to leave out, and the screen writer selects fields too,
// so the flag has to reach it: a field named by -f and excluded by -eof is not
// printed.
func TestExcludeOutputFieldsIsHonouredByTheScreenWriter(t *testing.T) {
	writer, path := fieldSelectionWriter(t, Options{Fields: "url,kv", ExcludeOutputFields: []string{"url"}})
	require.NoError(t, writer.Write(queriedResult("http://example.com/p?a=1")))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), "a=1")
	require.NotContains(t, string(data), "http://example.com/p", "url was excluded")
}

// The screen prints the url and nothing else unless -f names fields, so
// leaving url out leaves the line empty rather than printing it anyway.
func TestExcludeOutputFieldsLeavesThePlainScreenLineEmpty(t *testing.T) {
	writer, path := fieldSelectionWriter(t, Options{ExcludeOutputFields: []string{"url"}})
	require.NoError(t, writer.Write(queriedResult("http://example.com/p")))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Empty(t, data)
	left, fields := writer.EmptyFieldResults()
	require.Equal(t, int64(1), left)
	require.Equal(t, "url", fields)
}

// A template names its own fields, and -eof can name the same one: the tag
// then prints nothing instead of its value.
func TestExcludeOutputFieldsIsHonouredByTheTemplate(t *testing.T) {
	writer, path := fieldSelectionWriter(t, Options{OutputTemplate: "{{url}} {{fqdn}}", ExcludeOutputFields: []string{"url"}})
	require.NoError(t, writer.Write(queriedResult("http://example.com/p")))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(data), "http://example.com/p")
	require.Contains(t, string(data), "example.com")
}

// A form submission carries its pairs in the body and has no query, so a field
// selection that reads only the query prints nothing for it.
func TestFieldSelectionReadsThePairsOfAFormBody(t *testing.T) {
	writer, path := fieldSelectionWriter(t, Options{Fields: "kv"})
	result := &Result{
		Request: &navigation.Request{
			URL:     "http://example.com/login",
			Method:  http.MethodPost,
			Body:    "user=katana&pw=s3cret",
			Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		},
		Response: &navigation.Response{Resp: &http.Response{StatusCode: http.StatusOK}},
	}
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Contains(t, string(data), "user=katana")
	require.Contains(t, string(data), "pw=s3cret")
}

// A body that is not a form has no pairs, so it is not read as one.
func TestFieldSelectionDoesNotReadAJSONBodyAsAPair(t *testing.T) {
	writer, path := fieldSelectionWriter(t, Options{Fields: "kv"})
	result := &Result{
		Request: &navigation.Request{
			URL:     "http://example.com/api",
			Method:  http.MethodPost,
			Body:    `{"a":1}`,
			Headers: map[string]string{"Content-Type": "application/json"},
		},
		Response: &navigation.Response{Resp: &http.Response{StatusCode: http.StatusOK}},
	}
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Empty(t, data)
	left, _ := writer.EmptyFieldResults()
	require.Equal(t, int64(1), left, "the result is accounted for, not dropped in silence")
}

// A result the field selection renders empty is not written, and it is not an
// error either: the caller gates OnResult on the error, so a field selection
// must not decide which results a library caller sees. The run says once how
// many results it left out, and a result that does have a value still prints.
func TestFieldSelectionAccountsForResultsItRendersEmpty(t *testing.T) {
	writer, path := fieldSelectionWriter(t, Options{Fields: "kv"})
	require.NoError(t, writer.Write(queriedResult("http://example.com/no-query")), "an empty render is not an error")
	require.NoError(t, writer.Write(queriedResult("http://example.com/p?a=1")))
	require.NoError(t, writer.Write(queriedResult("http://example.com/also-no-query")))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "a=1\n", string(data), "only the result that has a value is written, on one line")
	left, fields := writer.EmptyFieldResults()
	require.Equal(t, int64(2), left, "both empty renders are accounted for")
	require.Equal(t, "kv", fields, "the run can name the fields that left them out")
	require.Equal(t, int64(1), writer.GetResultCount(), "the count is of results written")
}
