package output

import (
	"bufio"
	"os"
)

// fileWriter is a concurrent file based output writer.
type fileWriter struct {
	file   *os.File
	writer *bufio.Writer
}

// NewFileOutputWriter creates a new buffered writer for a file
func newFileOutputWriter(file string) (*fileWriter, error) {
	output, err := os.Create(file)
	if err != nil {
		return nil, err
	}
	return newFileOutputWriterFromHandle(output), nil
}

// newFileOutputWriterFromHandle buffers writes to a descriptor the caller
// already opened and reserved.
func newFileOutputWriterFromHandle(file *os.File) *fileWriter {
	return &fileWriter{file: file, writer: bufio.NewWriter(file)}
}

// WriteString writes an output to the underlying file
func (w *fileWriter) Write(data []byte) error {
	_, err := w.writer.Write(data)
	if err != nil {
		return err
	}
	_, err = w.writer.WriteRune('\n')
	return err
}

// Close closes the underlying writer flushing everything to disk. The flush is
// where buffered results reach the file, so its error is returned: a full disk
// or a closed file would otherwise be reported as a clean close and leave a
// truncated output file behind.
func (w *fileWriter) Close() error {
	flushErr := w.writer.Flush()
	//nolint:errcheck // we don't care whether sync failed or succeeded.
	w.file.Sync()
	closeErr := w.file.Close()
	if flushErr != nil {
		return flushErr
	}
	return closeErr
}
