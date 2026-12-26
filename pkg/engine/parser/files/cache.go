package files

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"sync"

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
}

// bodyCache keeps the known files of the origins this crawl has already read.
// A seed list is usually many URLs on one host, and robots.txt, the sitemap, the
// .git index and the well-known files are the same for all of them: without the
// cache the crawl fetches each of them once per seed, which is also the load a
// host that throttles the crawl is objecting to.
type bodyCache struct {
	mu      sync.Mutex
	entries map[string]*knownFile
	kept    int
}

func newBodyCache() *bodyCache {
	return &bodyCache{entries: make(map[string]*knownFile)}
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
	if c == nil || file == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxCachedKnownFiles || c.kept+len(file.body) > maxCachedKnownFileBytes {
		return
	}
	c.entries[key] = file
	c.kept += len(file.body)
}

// fetch reads rawURL, or returns what an earlier seed of the same origin got for
// it. The wait for the crawl's request limits happens only on a fetch: a file
// that is already in hand costs the host nothing. limit caps how much of a file
// is kept, and a file first read under a smaller cap is served as it was kept.
func (c *bodyCache) fetch(ctx context.Context, client *retryablehttp.Client, hooks *requestHooks, limit *requestLimit, rawURL string, sizeLimit int) (*knownFile, error) {
	if file, ok := c.get(rawURL); ok {
		return file, nil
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
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	file := &knownFile{
		requestURL: resp.Request.URL,
		status:     resp.StatusCode,
		header:     resp.Header,
	}
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		body, err := io.ReadAll(io.LimitReader(resp.Body, int64(sizeLimit)))
		if err != nil {
			return nil, err
		}
		file.body = body
	}
	c.put(rawURL, file)
	return file, nil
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
