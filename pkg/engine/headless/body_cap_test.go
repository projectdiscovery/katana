package headless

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

// writeResult is where a result the browser produced reaches the output. The
// standard engine stops reading at -mrs; the browser hands the body over
// whole, so the limit has to be applied here.
func TestWriteResultCapsResponseBodyAtMaxResponseSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.jsonl")
	writer, err := output.New(output.Options{
		JSON:               true,
		OutputFile:         path,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
	})
	require.NoError(t, err)

	headless := &Headless{options: &types.CrawlerOptions{
		Options:      &types.Options{BodyReadSize: 64},
		OutputWriter: writer,
	}}
	require.NoError(t, headless.writeResult(&output.Result{
		Request: &navigation.Request{URL: "https://example.com/big", Method: http.MethodGet},
		Response: &navigation.Response{
			Resp:       &http.Response{StatusCode: http.StatusOK, Header: http.Header{}},
			StatusCode: http.StatusOK,
			Body:       strings.Repeat("a", 4096),
		},
	}))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var written output.Result
	require.NoError(t, json.Unmarshal(data, &written))
	require.NotNil(t, written.Response)
	require.Len(t, written.Response.Body, 64, "the body written for a browser response must stop at -mrs")
}
