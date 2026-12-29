package runner

import (
	"strings"
	"sync"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// captureWriter records what the default logger writes, at the level it was
// written with, so a test can assert a notice a user would actually see.
type captureWriter struct {
	mu   sync.Mutex
	data []string
}

func (w *captureWriter) Write(data []byte, _ levels.Level) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.data = append(w.data, string(data))
}

func (w *captureWriter) all() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Join(w.data, "")
}

// captureDefaultLogger sends the default logger to a buffer at the level a run
// has without -v or -debug, and restores both after the test.
func captureDefaultLogger(t *testing.T) *captureWriter {
	t.Helper()
	capture := &captureWriter{}
	logger := gologger.DefaultLogger
	logger.SetWriter(capture)
	logger.SetMaxLevel(levels.LevelInfo)
	t.Cleanup(func() {
		logger.SetWriter(writer.NewCLI())
		logger.SetMaxLevel(levels.LevelInfo)
	})
	return capture
}

// -mrs 0 reads no body at all, which is the documented behaviour of a limit
// reader of zero bytes and what the browser engines are held to as well. The
// value is kept, and the run is told instead.
func TestValidateOptionsKeepsAZeroBodyReadSize(t *testing.T) {
	options := &types.Options{
		MaxDepth:     1,
		URLs:         []string{"https://example.com"},
		BodyReadSize: 0,
		Timeout:      5,
	}
	require.NoError(t, validateOptions(options))
	require.Equal(t, 0, options.BodyReadSize, "zero keeps the meaning it is tested for elsewhere")
}

// A negative size is not a smaller limit: the standard engine reads nothing
// while CapResponseBody leaves the body whole for the browser engines, so the
// run would report one thing and do another. It is refused, and the message
// says what to use instead.
func TestValidateOptionsRefusesANegativeBodyReadSize(t *testing.T) {
	for _, size := range []int{-1, -1024} {
		options := &types.Options{
			MaxDepth:     1,
			URLs:         []string{"https://example.com"},
			BodyReadSize: size,
			Timeout:      5,
		}
		err := validateOptions(options)
		require.ErrorContains(t, err, "max-response-size", "a negative size is refused")
		require.ErrorContains(t, err, "use 0 to read no body", "the message says what zero means")
	}
}

// The notice is the only thing the run gets for a body read size that reads
// nothing, so it has to be logged at a level the default run prints.
func TestValidateOptionsSaysWhenNoBodyIsRead(t *testing.T) {
	capture := captureDefaultLogger(t)
	options := &types.Options{
		MaxDepth:     1,
		URLs:         []string{"https://example.com"},
		BodyReadSize: 0,
		Timeout:      5,
	}
	require.NoError(t, validateOptions(options))
	require.Contains(t, capture.all(), "max response size is zero",
		"the notice is printed at the level a run without -v or -debug logs")
}

// A size that reads a body is not worth a notice.
func TestValidateOptionsIsSilentForABodyReadSize(t *testing.T) {
	capture := captureDefaultLogger(t)
	options := &types.Options{
		MaxDepth:     1,
		URLs:         []string{"https://example.com"},
		BodyReadSize: 1024,
		Timeout:      5,
	}
	require.NoError(t, validateOptions(options))
	require.Equal(t, 1024, options.BodyReadSize, "a size that reads a body is kept as it is")
	require.NotContains(t, capture.all(), "max response size is")
}
