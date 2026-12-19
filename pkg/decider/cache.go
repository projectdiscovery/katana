package decider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/projectdiscovery/gologger"
)

// Cache wraps a Decider with answer reuse, a per crawl call budget and
// optional record and replay through a JSON file.
type Cache struct {
	next     Decider
	path     string
	replay   bool
	maxCalls int

	mu       sync.Mutex
	calls    int
	answers  map[string]Answer
	inflight map[string]*flight
	// failed stops all calls once the provider rejects the configuration
	failed error
}

// flight is one provider call. Waiters share its result, including errors,
// so a bad answer is not asked again for every concurrent caller.
type flight struct {
	done chan struct{}
	a    Answer
	err  error
}

// NewCache loads recorded answers from path when it exists. With replay set,
// next is never called and unrecorded questions fail with ErrNotRecorded.
// maxCalls <= 0 means unlimited.
func NewCache(next Decider, path string, replay bool, maxCalls int) (*Cache, error) {
	if !replay && next == nil {
		return nil, errors.New("decider: provider is required when replay is disabled")
	}
	c := &Cache{next: next, path: path, replay: replay, maxCalls: maxCalls, answers: map[string]Answer{}, inflight: map[string]*flight{}}
	if path == "" {
		if replay {
			return nil, errors.New("decider: replay needs a recording file")
		}
		return c, nil
	}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist) && !replay:
		return c, nil
	case err != nil:
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		// a write cut short leaves an empty file, which holds no answer to keep
		if replay {
			return nil, errors.New("decider: replay needs a recording")
		}
		return c, nil
	}
	if err := json.Unmarshal(data, &c.answers); err != nil {
		return nil, err
	}
	if c.answers == nil {
		// a recording may be null, which unmarshals into a nil map
		c.answers = make(map[string]Answer)
	}
	return c, nil
}

func (c *Cache) Decide(ctx context.Context, q Question) (Answer, error) {
	if err := q.validate(); err != nil {
		return Answer{}, err
	}
	key := q.key()

	c.mu.Lock()
	if a, ok := c.answers[key]; ok {
		c.mu.Unlock()
		// recordings are files a user can edit, so they get the same check as live answers
		return a, q.check(a)
	}
	if c.replay {
		c.mu.Unlock()
		return Answer{}, ErrNotRecorded
	}
	if c.failed != nil {
		c.mu.Unlock()
		return Answer{}, c.failed
	}
	// the same form often appears on many pages crawled at once, so
	// identical questions wait for the first one instead of using budget
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.a, call.err
		case <-ctx.Done():
			return Answer{}, ctx.Err()
		}
	}
	if c.maxCalls > 0 && c.calls >= c.maxCalls {
		c.mu.Unlock()
		return Answer{}, ErrBudgetExceeded
	}
	c.calls++
	call := &flight{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	var (
		a        Answer
		err      error
		finished bool
	)
	defer func() {
		if finished {
			return
		}
		c.mu.Lock()
		delete(c.inflight, key)
		call.err = errors.New("decider: provider panicked")
		c.mu.Unlock()
		close(call.done)
	}()

	a, err = c.ask(ctx, q)

	c.mu.Lock()
	delete(c.inflight, key)
	call.a, call.err = a, err
	if err == nil {
		c.answers[key] = a
	} else if errors.Is(err, ErrUnavailable) && c.failed == nil {
		c.failed = err
		gologger.Error().Msgf("ai decider disabled: %s", err)
	}
	finished = true
	c.mu.Unlock()
	close(call.done)
	return a, err
}

func (c *Cache) ask(ctx context.Context, q Question) (Answer, error) {
	a, err := c.next.Decide(ctx, q)
	if err != nil {
		return Answer{}, err
	}
	return a, q.check(a)
}

// Close writes the recording, keeping answers loaded from an earlier run.
func (c *Cache) Close() error {
	if c.path == "" || c.replay {
		return nil
	}
	c.mu.Lock()
	data, err := json.MarshalIndent(c.answers, "", "  ")
	c.mu.Unlock()
	if err != nil {
		return err
	}
	// the crawl may be told to record into a directory that does not exist yet
	if dir := filepath.Dir(c.path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(c.path, data, 0o600)
}
