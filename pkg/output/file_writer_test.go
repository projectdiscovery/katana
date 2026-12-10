package output

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A crawl that could not write its results, such as one that ran out of disk,
// must not close the writer as if it had. The buffered bytes are only handed to
// the file on the flush that Close performs, so an error from that flush is the
// only report the caller gets.
func TestFileWriterCloseReportsFlushError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "results.txt")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o644))

	// a read-only handle accepts the buffered write and fails it on the flush
	file, err := os.Open(path)
	require.NoError(t, err)
	writer := &fileWriter{file: file, writer: bufio.NewWriter(file)}
	require.NoError(t, writer.Write([]byte("hello")))

	require.Error(t, writer.Close(), "a flush that failed must not be reported as a clean close")
}
