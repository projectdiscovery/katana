package files

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"

	"github.com/projectdiscovery/retryablehttp-go"
)

// maxCachedKnownFiles bounds how many known files one crawl remembers. A seed
// list can name thousands of URLs on a few hosts, and each host contributes a
// handful of known files; past this bound the cache stops growing and the files
// are fetched again rather than the cache growing with the seed list.
const maxCachedKnownFiles = 4096

// maxCachedKnownFileBytes bounds what the cache keeps in memory. A sitemap may
// be tens of megabytes, and the cache must not grow with the number of hosts a
// seed list names: past this budget a file is read and parsed but not kept.
const maxCachedKnownFileBytes = 64 << 20

// knownFile is what a host answered for one known file, kept so a second seed
// on the same origin reads it instead of fetching it again.
type knownFile struct {
	requestURL *url.URL
	status     int
	header     http.Header
	body       []byte
	// truncated is true when the body was cut at the read limit, so the file is
	// bigger than what is kept here
	truncated bool
	// limit is the size limit the body was read under: a waiter that needs more
	// than this of the file reads it again
	limit int
}

// size is what the entry costs the budget: the body and the headers it keeps,
// not only the body.
func (f *knownFile) size() int {
	size := len(f.body)
	for name, values := range f.header {
		size += len(name)
		for _, value := range values {
			size += len(value)
		}
	}
	return size
}

// bodyCache keeps the known files of the origins this crawl has already read.
// A seed list is usually many URLs on one host, and robots.txt, the sitemap, the
// .git index and the well-known files are the same for all of them: without the
// cache the crawl fetches each of them once per seed, which is also the load a
// host that throttles the crawl is objecting to.
type bodyCache struct {
	mu       sync.Mutex
	entries  map[string]*knownFile
	kept     int
	inflight map[string]*inflightFetch
	// onWait, when set, runs after a fetch joins another seed's inflight
	// fetch, so a test can order the leader after the waiter
	onWait func()
}

// inflightFetch is a fetch another seed is already doing for the same URL. The
// seeds that arrive while it runs wait for it instead of asking the host again.
type inflightFetch struct {
	done chan struct{}
	file *knownFile
	err  error
	// leaderCtxEnded is true when the seed that ran the fetch gave up on its
	// own context, so its error or short read is not an answer for waiters
	leaderCtxEnded bool
}

func newBodyCache() *bodyCache {
	return &bodyCache{
		entries:  make(map[string]*knownFile),
		inflight: make(map[string]*inflightFetch),
	}
}

func (c *bodyCache) get(key string) (*knownFile, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	file, ok := c.entries[key]
	return file, ok
}

func (c *bodyCache) put(key string, file *knownFile) {
	if c == nil || file == nil || file.truncated {
		// a body cut at the read limit is not the file: a later seed that asks
		// for more of it would be served the short one
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// the entry this one replaces gives its bytes back, so a URL read twice is
	// charged once
	previous := c.entries[key]
	kept := c.kept
	if previous != nil {
		kept -= previous.size()
	}
	if previous == nil && len(c.entries) >= maxCachedKnownFiles {
		return
	}
	size := file.size()
	if kept+size > maxCachedKnownFileBytes {
		return
	}
	c.entries[key] = file
	c.kept = kept + size
}

// fetch reads rawURL, or returns what an earlier seed of the same origin got for
// it. The wait for the crawl's request limits happens only on a fetch: a file
// that is already in hand costs the host nothing. limit caps how much of a file
// is kept, and a file first read under a smaller cap is served as it was kept.
func (c *bodyCache) fetch(ctx context.Context, client *retryablehttp.Client, hooks *requestHooks, limit *requestLimit, rawURL string, sizeLimit int) (*knownFile, error) {
	if file, ok := c.get(rawURL); ok {
		return file, nil
	}
	// A seed already throttled must not claim or wait on the shared inflight slot.
	if throttledRun(ctx) {
		return nil, errKnownFilesThrottled
	}
	// one seed fetches a file the others are waiting for, rather than every
	// seed of the origin asking the host for the same robots.txt
	if c != nil {
		c.mu.Lock()
		if running, ok := c.inflight[rawURL]; ok {
			onWait := c.onWait
			c.mu.Unlock()
			if onWait != nil {
				onWait()
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-running.done:
				// the caller that fetched gave up on its own context, or kept
				// less of the file than this one needs: neither is this
				// caller's answer, so it asks for the file itself. A timeout or
				// error from the host is shared with the waiters
				canceled := running.leaderCtxEnded && ctx.Err() == nil
				leaderThrottled := errors.Is(running.err, errKnownFilesThrottled) && !throttledRun(ctx)
				tooShort := running.file != nil && running.file.truncated && running.file.limit < sizeLimit
				if canceled || leaderThrottled || tooShort {
					// the finished fetch is not this caller's answer, and the
					// entry is only this caller's to clear: the seed that ran it
					// has already removed its own
					c.mu.Lock()
					if c.inflight[rawURL] == running {
						delete(c.inflight, rawURL)
					}
					c.mu.Unlock()
					return c.fetch(ctx, client, hooks, limit, rawURL, sizeLimit)
				}
				return running.file, running.err
			}
		}
		running := &inflightFetch{done: make(chan struct{})}
		c.inflight[rawURL] = running
		c.mu.Unlock()
		completed := false
		defer func() {
			c.mu.Lock()
			if c.inflight[rawURL] == running {
				delete(c.inflight, rawURL)
			}
			if !completed {
				running.leaderCtxEnded = true
				close(running.done)
			}
			c.mu.Unlock()
		}()
		file, err := c.fetchOnce(ctx, client, hooks, limit, rawURL, sizeLimit)
		leaderCtxEnded := ctx.Err() != nil
		c.mu.Lock()
		running.file, running.err = file, err
		running.leaderCtxEnded = leaderCtxEnded
		completed = true
		close(running.done)
		c.mu.Unlock()
		return file, err
	}
	return c.fetchOnce(ctx, client, hooks, limit, rawURL, sizeLimit)
}

func (c *bodyCache) fetchOnce(ctx context.Context, client *retryablehttp.Client, hooks *requestHooks, limit *requestLimit, rawURL string, sizeLimit int) (*knownFile, error) {
	if throttledRun(ctx) {
		return nil, errKnownFilesThrottled
	}
	if err := limit.wait(ctx, rawURL); err != nil {
		return nil, err
	}
	req, err := hooks.build(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	hooks.saw(resp)
	if resp != nil {
		noteThrottle(ctx, resp.StatusCode)
	}
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	file := &knownFile{
		requestURL: resp.Request.URL,
		status:     resp.StatusCode,
		header:     resp.Header,
		limit:      sizeLimit,
	}
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		// one byte past the limit says whether the file is longer than what is
		// kept, which decides whether it may be served to a later seed
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, int64(sizeLimit)+1))
		if len(body) > sizeLimit {
			file.truncated = true
			body = body[:sizeLimit]
		}
		file.body = body
		if readErr != nil {
			// the bytes read before the error still carry the entries that came
			// before it, so they go back with the error for the parser to use
			file.truncated = true
			return file, readErr
		}
	}
	if !transientKnownFileStatus(file.status) {
		c.put(rawURL, file)
	}
	return file, nil
}

// transientKnownFileStatus reports whether a status is a host saying it cannot
// answer right now rather than what the file is. Such an answer is not kept, so
// a later seed of the origin reads the file again once the host recovers.
func transientKnownFileStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// response rebuilds the response a cached file was read from, for the crawl
// requests built from it.
func (f *knownFile) response() *http.Response {
	return &http.Response{
		Status:     http.StatusText(f.status),
		StatusCode: f.status,
		Header:     f.header,
		Request:    &http.Request{URL: f.requestURL},
	}
}

// ok reports whether the file was served.
func (f *knownFile) ok() bool {
	return f.status >= 200 && f.status <= 299
}

// errKnownFilesThrottled ends the known files of a seed whose host kept
// throttling them after the wait it asked for.
var errKnownFilesThrottled = errors.New("known files skipped: the host is still throttling them")

type throttleRunKey struct{}

// throttleRun counts the throttled answers a seed's known files got.
type throttleRun struct{ count atomic.Int32 }

func withThrottleRun(ctx context.Context) context.Context {
	if _, ok := ctx.Value(throttleRunKey{}).(*throttleRun); ok {
		return ctx
	}
	return context.WithValue(ctx, throttleRunKey{}, &throttleRun{})
}

// noteThrottle counts a 429 or 503. The first one only tells the crawl what to
// wait: every fetch after it waits that out in the request limiter, so a second
// one means the host throttles after its own wait, and the rest of the seed's
// known files would each wait again before the crawl duration starts.
func noteThrottle(ctx context.Context, status int) {
	if status != http.StatusTooManyRequests && status != http.StatusServiceUnavailable {
		return
	}
	if run, ok := ctx.Value(throttleRunKey{}).(*throttleRun); ok {
		run.count.Add(1)
	}
}

func throttledRun(ctx context.Context) bool {
	run, ok := ctx.Value(throttleRunKey{}).(*throttleRun)
	return ok && run.count.Load() >= 2
}
