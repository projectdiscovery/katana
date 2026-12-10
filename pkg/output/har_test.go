package output

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

type harFile struct {
	Log struct {
		Version string `json:"version"`
		Creator struct {
			Name string `json:"name"`
		} `json:"creator"`
		Entries []harEntry `json:"entries"`
	} `json:"log"`
}

func harResult(rawURL, body string) *Result {
	u, _ := url.Parse(rawURL)
	req := &http.Request{
		Method: http.MethodGet,
		URL:    u,
		Header: http.Header{
			"Authorization": {"Bearer secret-token"},
			"Cookie":        {"session=abc"},
			"User-Agent":    {"katana-test"},
		},
	}
	return &Result{
		Timestamp: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC),
		Request:   &navigation.Request{Method: http.MethodGet, URL: rawURL},
		Response: &navigation.Response{
			Resp: &http.Response{
				StatusCode: http.StatusOK,
				Proto:      "HTTP/1.1",
				Request:    req,
				Header: http.Header{
					"Content-Type": {"text/html"},
					"Set-Cookie":   {"session=xyz", "theme=dark"},
				},
			},
			Body: body,
		},
	}
}

func readHAR(t *testing.T, path string) harFile {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var har harFile
	require.NoError(t, json.Unmarshal(data, &har), string(data))
	return har
}

func TestHARWriterEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	require.NoError(t, writer.Write(harResult("http://example.com/a?id=1&q=x", "<a href=/b>b</a>")))
	require.NoError(t, writer.Write(harResult("http://example.com/logo.bin", "\xff\xfe\x00")))
	// discovered but never requested: nothing to put in a HAR entry
	require.NoError(t, writer.Write(&Result{Request: &navigation.Request{Method: http.MethodGet, URL: "http://example.com/c"}}))
	require.NoError(t, writer.Close())

	har := readHAR(t, path)
	require.Equal(t, "1.2", har.Log.Version)
	require.Equal(t, "katana", har.Log.Creator.Name)
	require.Len(t, har.Log.Entries, 2)

	first := har.Log.Entries[0]
	require.Equal(t, "2026-12-10T09:00:00Z", first.StartedDateTime)
	require.Equal(t, "http://example.com/a?id=1&q=x", first.Request.URL)
	require.Equal(t, []harNameValue{{"id", "1"}, {"q", "x"}}, first.Request.QueryString)
	require.Equal(t, []harNameValue{
		{"Authorization", harRedacted},
		{"Cookie", harRedacted},
		{"User-Agent", "katana-test"},
	}, first.Request.Headers)
	require.Equal(t, []harNameValue{
		{"Content-Type", "text/html"},
		{"Set-Cookie", harRedacted},
		{"Set-Cookie", harRedacted},
	}, first.Response.Headers)
	require.Equal(t, 200, first.Response.Status)
	require.Equal(t, "OK", first.Response.StatusText)
	require.Equal(t, "<a href=/b>b</a>", first.Response.Content.Text)
	require.Empty(t, first.Response.Content.Encoding)

	binary := har.Log.Entries[1].Response.Content
	require.Equal(t, "base64", binary.Encoding)
	require.Equal(t, "//4A", binary.Text)
}

func TestHARWriterOmitBody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, OmitBody: true, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	result := harResult("http://example.com/", "<html>body</html>")
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	content := readHAR(t, path).Log.Entries[0].Response.Content
	require.Empty(t, content.Text)
	require.Equal(t, len("<html>body</html>"), content.Size)
	require.Equal(t, "<html>body</html>", result.Response.Body)
}

func TestHARWriterEmptyCrawlIsValid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.Empty(t, readHAR(t, path).Log.Entries)
}

func TestHARWriterSkipsFilteredResults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{
		HARFile:            path,
		ExtensionValidator: extensions.NewValidator(nil, []string{"png"}, true),
	})
	require.NoError(t, err)
	require.Error(t, writer.Write(harResult("http://example.com/image.png", "x")))
	require.NoError(t, writer.Write(harResult("http://example.com/page", "y")))
	require.NoError(t, writer.Close())

	entries := readHAR(t, path).Log.Entries
	require.Len(t, entries, 1)
	require.Equal(t, "http://example.com/page", entries[0].Request.URL)
}
