package output

import (
	"bufio"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// A results flush that fails must not stop the writer from closing the error
// log. Error records are buffered too, so skipping that close loses them
// silently, and the file handle is left open.
func TestStandardWriterCloseClosesErrorFileWhenResultsFlushFails(t *testing.T) {
	dir := t.TempDir()
	resultsPath := filepath.Join(dir, "results.txt")
	errorsPath := filepath.Join(dir, "errors.txt")
	require.NoError(t, os.WriteFile(resultsPath, nil, 0o644))
	require.NoError(t, os.WriteFile(errorsPath, nil, 0o644))

	// a read-only handle accepts the buffered results and fails them on the flush
	resultsFile, err := os.Open(resultsPath)
	require.NoError(t, err)
	errorsFile, err := os.OpenFile(errorsPath, os.O_WRONLY, 0o644)
	require.NoError(t, err)

	writer := &StandardWriter{
		outputMutex: &sync.Mutex{},
		outputFile:  &fileWriter{file: resultsFile, writer: bufio.NewWriter(resultsFile)},
		errorFile:   &fileWriter{file: errorsFile, writer: bufio.NewWriter(errorsFile)},
	}
	require.NoError(t, writer.outputFile.Write([]byte("result")))
	require.NoError(t, writer.WriteErr(&Error{Endpoint: "https://example.com", Error: "boom"}))

	err = writer.Close()
	require.Error(t, err, "the failed results flush must still be reported")

	data, readErr := os.ReadFile(errorsPath)
	require.NoError(t, readErr)
	require.Contains(t, string(data), "boom", "the error log must be closed so its buffered records reach the file")
}
