package files

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"io"
	"net"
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
	// Responses exceeding this size bypass the cache and are not coalesced across
	// concurrent callers so one caller's stream is never buffered unboundedly.
	maxCachedKnownFileBytes = 4 << 20
	// maxCachedTotalBytes bounds total body bytes retained across all entries in
	// one KnownFiles response cache.
	maxCachedTotalBytes int64 = 64 << 20
)

type knownFileCacheKey struct{}
type redirectScopeIdentityKey struct{}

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
	complete      bool
}

func (c *cachedResponse) canSatisfy(maxBodyBytes int64) bool {
	if c.complete {
		return true
	}
	return maxBodyBytes > 0 && maxBodyBytes <= int64(len(c.body))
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

type prefixErrReadCloser struct {
	prefix *bytes.Reader
	err    error
	closer io.Closer
}

func (p *prefixErrReadCloser) Read(b []byte) (int, error) {
	if p.prefix.Len() > 0 {
		n, _ := p.prefix.Read(b)
		return n, nil
	}
	return 0, p.err
}

func (p *prefixErrReadCloser) Close() error {
	if p.closer != nil {
		return p.closer.Close()
	}
	return nil
}

type beforeFetchError struct {
	err error
}

func (e beforeFetchError) Error() string { return e.err.Error() }
func (e beforeFetchError) Unwrap() error { return e.err }

type inflightCall struct {
	done           chan struct{}
	entry          *cachedResponse
	partial        *cachedResponse
	err            error
	leaderCanceled bool
	waiters        int
}

type responseCache struct {
	maxEntries int
	maxBytes   int64
	bytes      int64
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
		maxBytes:   maxCachedTotalBytes,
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

func withRedirectScope(ctx context.Context, scope ScopeValidator, root string) context.Context {
	if scope == nil {
		return ctx
	}
	ctx = context.WithValue(ctx, redirectScopeKey{}, func(u *url.URL) bool {
		return scope(u, root)
	})
	return context.WithValue(ctx, redirectScopeIdentityKey{}, root)
}

func requestCacheKey(ctx context.Context, req *retryablehttp.Request) string {
	if req == nil || req.Request == nil || req.Request.URL == nil {
		return ""
	}
	u := *req.Request.URL
	u.Fragment = ""
	scopeID, _ := ctx.Value(redirectScopeIdentityKey{}).(string)
	return u.String() + "\x00" + req.Header.Get("Authorization") + "\x00" + scopeID
}

func (c *responseCache) getForSize(key string, maxBodyBytes int64) (*cachedResponse, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	elem, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	entry := elem.Value.(*cachedResponse)
	if !entry.canSatisfy(maxBodyBytes) {
		return nil, false
	}
	c.order.MoveToFront(elem)
	return entry, true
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
		prev := elem.Value.(*cachedResponse)
		// Never replace a complete response or a longer prefix with a shorter incomplete prefix.
		if prev.complete && !entry.complete {
			return
		}
		if !prev.complete && !entry.complete && len(entry.body) <= len(prev.body) {
			return
		}
		c.bytes += int64(len(entry.body)) - int64(len(prev.body))
		elem.Value = entry
		c.order.MoveToFront(elem)
	} else {
		elem := c.order.PushFront(entry)
		c.entries[entry.key] = elem
		c.bytes += int64(len(entry.body))
	}
	for c.order.Len() > c.maxEntries || (c.maxBytes > 0 && c.bytes > c.maxBytes && c.order.Len() > 1) {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}
		c.bytes -= int64(len(oldest.Value.(*cachedResponse).body))
		c.order.Remove(oldest)
		delete(c.entries, oldest.Value.(*cachedResponse).key)
	}
}

func readUpTo(r io.Reader, max int64) ([]byte, error) {
	var buf bytes.Buffer
	tmp := make([]byte, 32*1024)
	for int64(buf.Len()) < max {
		want := int64(len(tmp))
		if rem := max - int64(buf.Len()); rem < want {
			want = rem
		}
		n, err := r.Read(tmp[:want])
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return buf.Bytes(), nil
			}
			return buf.Bytes(), err
		}
	}
	return buf.Bytes(), nil
}

func isTimeoutError(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// cachedDo executes req through client, reusing a bounded per-crawl response
// cache keyed by URL (without fragment), Authorization header, and active
// redirect-scope root. Bounded bodies for all status codes (including 404/429)
// are cached so missing/throttled files are not requested repeatedly across
// seeds on the same origin. Transport/read errors are not cached; ordinary
// failures are shared with concurrent waiters, while a canceled leader causes
// live waiters to retry. Responses larger than maxCachedKnownFileBytes bypass
// caching and are not coalesced across concurrent callers.
//
// If beforeFetch is non-nil, it runs only on a cache-miss leader right before
// client.Do, preventing LRU eviction between a pre-check and fetch from
// bypassing the rate limiter.
func cachedDo(ctx context.Context, client *retryablehttp.Client, req *retryablehttp.Request, maxBodyBytes int64, lookAhead bool, beforeFetch func(context.Context) error) (*http.Response, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	cache := responseCacheFromContext(ctx)
	key := requestCacheKey(ctx, req)
	if cache == nil || key == "" {
		if beforeFetch != nil {
			if err := beforeFetch(ctx); err != nil {
				return nil, err
			}
		}
		return client.Do(req)
	}

	readCap := maxBodyBytes
	if readCap <= 0 || readCap > maxCachedKnownFileBytes {
		readCap = maxCachedKnownFileBytes
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry, ok := cache.getForSize(key, readCap); ok {
			return entry.toHTTPResponse(req), nil
		}

		cache.mu.Lock()
		if elem, ok := cache.entries[key]; ok {
			entry := elem.Value.(*cachedResponse)
			if entry.canSatisfy(readCap) {
				cache.order.MoveToFront(elem)
				cache.mu.Unlock()
				return entry.toHTTPResponse(req), nil
			}
		}
		if call, ok := cache.inflight[key]; ok {
			call.waiters++
			cache.mu.Unlock()
			select {
			case <-call.done:
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if call.entry != nil {
					if call.entry.canSatisfy(readCap) {
						return call.entry.toHTTPResponse(req), nil
					}
					continue
				}
				if call.partial != nil {
					r := call.partial.toHTTPResponse(req)
					r.Body = &prefixErrReadCloser{
						prefix: bytes.NewReader(call.partial.body),
						err:    call.err,
					}
					return r, nil
				}
				if call.err != nil {
					// Retry only when the leader's context was canceled; share ordinary failures.
					if call.leaderCanceled {
						continue
					}
					return nil, call.err
				}
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		call := &inflightCall{done: make(chan struct{})}
		cache.inflight[key] = call
		cache.mu.Unlock()

		finishErr := func(err error, canceled bool) {
			cache.mu.Lock()
			call.err = err
			call.leaderCanceled = canceled
			delete(cache.inflight, key)
			close(call.done)
			cache.mu.Unlock()
		}

		if beforeFetch != nil {
			if err := beforeFetch(ctx); err != nil {
				wrapped := beforeFetchError{err: err}
				finishErr(wrapped, ctx.Err() != nil)
				return nil, wrapped
			}
		}

		resp, err := client.Do(req)
		if err != nil {
			finishErr(err, ctx.Err() != nil)
			return nil, err
		}

		readLimit := readCap
		if lookAhead {
			readLimit++
		}
		buf, rerr := readUpTo(resp.Body, readLimit)
		if rerr != nil {
			// If the caller context is still live, exactly readCap bytes arrived,
			// and only the 1-byte look-ahead timed out, return those bytes plus
			// the timeout error uncached so interrupted lines are not treated as EOF.
			if lookAhead && ctx.Err() == nil && int64(len(buf)) >= readCap && isTimeoutError(rerr) {
				_ = resp.Body.Close()
				var finalURL *url.URL
				if resp.Request != nil && resp.Request.URL != nil {
					cp := *resp.Request.URL
					finalURL = &cp
				}
				partial := &cachedResponse{
					key:           key,
					status:        resp.Status,
					statusCode:    resp.StatusCode,
					proto:         resp.Proto,
					protoMajor:    resp.ProtoMajor,
					protoMinor:    resp.ProtoMinor,
					header:        resp.Header.Clone(),
					finalURL:      finalURL,
					body:          buf[:readCap],
					contentLength: readCap,
				}
				cache.mu.Lock()
				call.partial = partial
				call.err = rerr
				delete(cache.inflight, key)
				close(call.done)
				cache.mu.Unlock()
				resp.Body = &prefixErrReadCloser{
					prefix: bytes.NewReader(buf[:readCap]),
					err:    rerr,
				}
				resp.ContentLength = readCap
				return resp, nil
			}
			canceled := ctx.Err() != nil
			if canceled {
				finishErr(rerr, true)
				_ = resp.Body.Close()
				return nil, rerr
			}
			// Share recoverable partial-read prefix uncached with concurrent waiters.
			var finalURL *url.URL
			if resp.Request != nil && resp.Request.URL != nil {
				cp := *resp.Request.URL
				finalURL = &cp
			}
			partial := &cachedResponse{
				key:           key,
				status:        resp.Status,
				statusCode:    resp.StatusCode,
				proto:         resp.Proto,
				protoMajor:    resp.ProtoMajor,
				protoMinor:    resp.ProtoMinor,
				header:        resp.Header.Clone(),
				finalURL:      finalURL,
				body:          buf,
				contentLength: int64(len(buf)),
			}
			cache.mu.Lock()
			call.partial = partial
			call.err = rerr
			delete(cache.inflight, key)
			close(call.done)
			cache.mu.Unlock()
			resp.Body = &prefixErrReadCloser{
				prefix: bytes.NewReader(buf),
				err:    rerr,
				closer: resp.Body,
			}
			return resp, nil
		}

		// Oversized bodies bypass caching and are streamed straight to the caller.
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
		_ = resp.Body.Close()

		complete := int64(len(buf)) < readCap
		if lookAhead {
			complete = int64(len(buf)) <= readCap
		}
		body := buf
		if !complete {
			body = buf[:readCap]
		}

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
			complete:      complete,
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
