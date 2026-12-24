package files

import (
	"bytes"
	"container/list"
	"context"
	"io"
	"net/http"
	"net/url"
	"sync"

	"github.com/projectdiscovery/retryablehttp-go"
)

const (
	// maxCachedKnownFiles bounds the number of known-file responses cached per
	// KnownFiles instance so crawls across thousands of origins stay bounded.
	maxCachedKnownFiles = 2048
	// maxCachedKnownFileBytes bounds the size of any single cached response body.
	maxCachedKnownFileBytes = 4 << 20
)

type knownFileCacheKey struct{}

type cachedResponse struct {
	key           string
	status        string
	statusCode    int
	proto         string
	protoMajor    int
	protoMinor    int
	header        http.Header
	finalURL      *url.URL
	body          []byte
	contentLength int64
}

func (c *cachedResponse) toHTTPResponse(req *retryablehttp.Request) *http.Response {
	var finalURL *url.URL
	if c.finalURL != nil {
		cp := *c.finalURL
		finalURL = &cp
	} else if req != nil && req.Request != nil && req.Request.URL != nil {
		cp := *req.Request.URL
		finalURL = &cp
	}
	var httpReq *http.Request
	if req != nil && req.Request != nil {
		r := req.Request.Clone(req.Context())
		r.URL = finalURL
		httpReq = r
	} else {
		httpReq = &http.Request{Method: http.MethodGet, URL: finalURL}
	}
	return &http.Response{
		Status:        c.status,
		StatusCode:    c.statusCode,
		Proto:         c.proto,
		ProtoMajor:    c.protoMajor,
		ProtoMinor:    c.protoMinor,
		Header:        c.header.Clone(),
		Body:          io.NopCloser(bytes.NewReader(c.body)),
		ContentLength: c.contentLength,
		Request:       httpReq,
	}
}

type inflightCall struct {
	done  chan struct{}
	entry *cachedResponse
	err   error
}

type responseCache struct {
	maxEntries int
	mu         sync.Mutex
	entries    map[string]*list.Element
	order      *list.List // front = most recently used
	inflight   map[string]*inflightCall
}

func newResponseCache(maxEntries int) *responseCache {
	if maxEntries <= 0 {
		maxEntries = maxCachedKnownFiles
	}
	return &responseCache{
		maxEntries: maxEntries,
		entries:    make(map[string]*list.Element),
		order:      list.New(),
		inflight:   make(map[string]*inflightCall),
	}
}

func withResponseCache(ctx context.Context, cache *responseCache) context.Context {
	if cache == nil {
		return ctx
	}
	return context.WithValue(ctx, knownFileCacheKey{}, cache)
}

func responseCacheFromContext(ctx context.Context) *responseCache {
	if ctx == nil {
		return nil
	}
	cache, _ := ctx.Value(knownFileCacheKey{}).(*responseCache)
	return cache
}

func requestCacheKey(req *retryablehttp.Request) string {
	if req == nil || req.Request == nil || req.Request.URL == nil {
		return ""
	}
	u := *req.Request.URL
	u.Fragment = ""
	return u.String() + "\x00" + req.Header.Get("Authorization")
}

func (c *responseCache) get(key string) (*cachedResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	elem, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	c.order.MoveToFront(elem)
	return elem.Value.(*cachedResponse), true
}

func (c *responseCache) put(entry *cachedResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.entries[entry.key]; ok {
		elem.Value = entry
		c.order.MoveToFront(elem)
		return
	}
	elem := c.order.PushFront(entry)
	c.entries[entry.key] = elem
	for c.order.Len() > c.maxEntries {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}
		c.order.Remove(oldest)
		delete(c.entries, oldest.Value.(*cachedResponse).key)
	}
}

func hasCachedResponse(ctx context.Context, rawURL string) bool {
	cache := responseCacheFromContext(ctx)
	if cache == nil {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	u.Fragment = ""
	_, ok := cache.get(u.String() + "\x00")
	return ok
}

// cachedDo executes req through client, reusing a bounded per-crawl response
// cache keyed by URL (without fragment) and Authorization header. Status codes
// such as 404 or 429 are cached so missing/throttled files are not requested
// repeatedly across seeds on the same origin; transport errors are not cached.
func cachedDo(ctx context.Context, client *retryablehttp.Client, req *retryablehttp.Request, maxBodyBytes int64) (*http.Response, error) {
	cache := responseCacheFromContext(ctx)
	key := requestCacheKey(req)
	if cache == nil || key == "" {
		return client.Do(req)
	}

	for {
		if entry, ok := cache.get(key); ok {
			return entry.toHTTPResponse(req), nil
		}

		cache.mu.Lock()
		if elem, ok := cache.entries[key]; ok {
			cache.order.MoveToFront(elem)
			entry := elem.Value.(*cachedResponse)
			cache.mu.Unlock()
			return entry.toHTTPResponse(req), nil
		}
		if call, ok := cache.inflight[key]; ok {
			cache.mu.Unlock()
			select {
			case <-call.done:
				if call.entry != nil {
					return call.entry.toHTTPResponse(req), nil
				}
				if call.err != nil {
					// If only the leader's context was canceled, retry with ours.
					if ctx.Err() == nil {
						continue
					}
					return nil, ctx.Err()
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		call := &inflightCall{done: make(chan struct{})}
		cache.inflight[key] = call
		cache.mu.Unlock()

		resp, err := client.Do(req)
		if err != nil {
			cache.mu.Lock()
			call.err = err
			delete(cache.inflight, key)
			close(call.done)
			cache.mu.Unlock()
			return nil, err
		}

		readCap := maxBodyBytes
		if readCap <= 0 || readCap > maxCachedKnownFileBytes {
			readCap = maxCachedKnownFileBytes
		}
		var body []byte
		if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			buf, rerr := io.ReadAll(io.LimitReader(resp.Body, readCap+1))
			if rerr != nil {
				_ = resp.Body.Close()
				cache.mu.Lock()
				call.err = rerr
				delete(cache.inflight, key)
				close(call.done)
				cache.mu.Unlock()
				return nil, rerr
			}
			// If the body exceeds the cache cap, stream it straight to the caller without caching.
			if int64(len(buf)) > maxCachedKnownFileBytes {
				resp.Body = struct {
					io.Reader
					io.Closer
				}{
					Reader: io.MultiReader(bytes.NewReader(buf), resp.Body),
					Closer: resp.Body,
				}
				cache.mu.Lock()
				delete(cache.inflight, key)
				close(call.done)
				cache.mu.Unlock()
				return resp, nil
			}
			body = buf
		}
		_ = resp.Body.Close()

		var finalURL *url.URL
		if resp.Request != nil && resp.Request.URL != nil {
			cp := *resp.Request.URL
			finalURL = &cp
		}
		entry := &cachedResponse{
			key:           key,
			status:        resp.Status,
			statusCode:    resp.StatusCode,
			proto:         resp.Proto,
			protoMajor:    resp.ProtoMajor,
			protoMinor:    resp.ProtoMinor,
			header:        resp.Header.Clone(),
			finalURL:      finalURL,
			body:          body,
			contentLength: int64(len(body)),
		}
		cache.put(entry)

		cache.mu.Lock()
		call.entry = entry
		delete(cache.inflight, key)
		close(call.done)
		cache.mu.Unlock()
		return entry.toHTTPResponse(req), nil
	}
}
