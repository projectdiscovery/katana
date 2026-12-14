package headless

//nolint:depguard // the package imports katana, which depguard's default list does not allow
import (
	"sync"

	"github.com/projectdiscovery/katana/pkg/output"
)

// foundRows holds the request-only results of URLs found in responses. The
// browser may still fetch such a URL, and a written row cannot be replaced, so
// the rows wait until the crawl ends and write then.
//
// The browser can report a response after the crawl ends, until its pages are
// closed. Rows added after flush are written at once, so none is lost.
type foundRows struct {
	mu      sync.Mutex
	rows    []*output.Result
	flushed bool
	// write writes the rows whose URL the browser did not fetch.
	write func(rows []*output.Result)
}

func newFoundRows(write func(rows []*output.Result)) *foundRows {
	return &foundRows{mu: sync.Mutex{}, rows: nil, flushed: false, write: write}
}

// add holds rows until flush, or writes them when flush has already run.
func (f *foundRows) add(rows []*output.Result) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.flushed {
		f.write(rows)

		return
	}

	f.rows = append(f.rows, rows...)
}

// flush writes the held rows and makes later adds write at once.
func (f *foundRows) flush() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.flushed = true
	f.write(f.rows)
	f.rows = nil
}
