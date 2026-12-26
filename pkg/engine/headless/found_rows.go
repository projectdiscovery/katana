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
// A fetch of a held URL removes its row, so the held set tracks the found
// links the browser has not fetched rather than every link found.
//
// The browser can report a response after the crawl ends, until its pages are
// closed. Rows added after flush are written at once, so none is lost.
type foundRows struct {
	mu        sync.Mutex
	rows      []*output.Result
	keys      []string
	index     map[string]int
	flushed   bool
	flushDone chan struct{}
	// write writes the rows whose URL the browser did not fetch.
	write func(rows []*output.Result)
	// key identifies the row for removal when the URL is fetched.
	key func(row *output.Result) string
}

func newFoundRows(write func(rows []*output.Result)) *foundRows {
	return newFoundRowsForKey(write, func(row *output.Result) string {
		if row == nil || row.Request == nil {
			return ""
		}

		return row.Request.URL
	})
}

func newFoundRowsForKey(write func(rows []*output.Result), key func(row *output.Result) string) *foundRows {
	//nolint:exhaustruct,exhaustruct_v5 // rows and keys start empty
	return &foundRows{write: write, key: key}
}

// add holds rows until flush, or writes them when flush has already run.
func (f *foundRows) add(rows []*output.Result) {
	var now []*output.Result

	f.mu.Lock()
	if f.flushed {
		now = rows
		f.mu.Unlock()
		if len(now) > 0 {
			f.write(now)
		}

		return
	}

	if f.index == nil {
		f.index = make(map[string]int)
	}
	for _, row := range rows {
		key := f.key(row)
		if _, held := f.index[key]; held {
			continue
		}
		f.index[key] = len(f.rows)
		f.rows = append(f.rows, row)
		f.keys = append(f.keys, key)
	}
	f.mu.Unlock()
}

// remove drops the held row with key, as its fetch has its own row. It must be
// called under the caller's fetch lock so that a flush writes either the found
// row or the fetched one, never both.
func (f *foundRows) remove(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	idx, ok := f.index[key]
	if !ok {
		return
	}

	last := len(f.rows) - 1
	if idx != last {
		lastKey := f.keys[last]
		f.rows[idx] = f.rows[last]
		f.keys[idx] = lastKey
		f.index[lastKey] = idx
	}
	f.rows[last] = nil
	f.keys[last] = ""
	f.rows = f.rows[:last]
	f.keys = f.keys[:last]
	delete(f.index, key)
}

// flush writes the held rows and makes later adds write at once. A concurrent
// caller waits until the first write finishes before returning.
func (f *foundRows) flush() {
	f.mu.Lock()
	if f.flushed {
		done := f.flushDone
		f.mu.Unlock()
		if done != nil {
			<-done
		}

		return
	}
	f.flushed = true
	done := make(chan struct{})
	f.flushDone = done
	rows := f.rows
	f.rows = nil
	f.keys = nil
	f.index = nil
	f.mu.Unlock()

	defer close(done)
	if len(rows) > 0 {
		f.write(rows)
	}
}
