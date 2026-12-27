package browser

import (
	"sync"
	"time"
)

// overtakeBound is how long a result may wait ready behind an earlier result
// whose body fetch is still running before it is reported first.
const overtakeBound = time.Second

type orderedEntry struct {
	run     func()
	ready   bool
	done    bool
	started bool
	readyAt time.Time
	start   chan struct{}
}

// orderedRunner runs callbacks one at a time, in submission order. An entry
// whose prepare step is still running holds its place, but only until a later
// entry has been ready for the bound: then the later entries run first, still
// in order among themselves, and the slow one runs when it is ready and no
// callback is running. A callback that has started is always waited for.
type orderedRunner struct {
	mu      sync.Mutex
	bound   time.Duration
	entries []*orderedEntry
	running bool
	timer   *time.Timer
}

func (o *orderedRunner) overtake() time.Duration {
	if o.bound > 0 {
		return o.bound
	}
	return overtakeBound
}

// submit starts prepare on its own goroutine, then calls the function it
// returns through call once the entry is scheduled. done runs when the
// goroutine ends.
func (o *orderedRunner) submit(prepare func() func(), call func(func()), done func()) {
	e := &orderedEntry{start: make(chan struct{})}
	o.mu.Lock()
	o.entries = append(o.entries, e)
	o.mu.Unlock()

	go func() {
		defer done()
		run := prepare()
		o.mu.Lock()
		if run == nil {
			e.done = true
		} else {
			e.run, e.ready, e.readyAt = run, true, time.Now()
		}
		o.pumpLocked()
		o.mu.Unlock()
		if run == nil {
			return
		}
		<-e.start
		call(run)
		o.mu.Lock()
		e.done = true
		o.running = false
		o.pumpLocked()
		o.mu.Unlock()
	}()
}

// pumpLocked starts the next eligible entry when no callback is running.
func (o *orderedRunner) pumpLocked() {
	kept := o.entries[:0]
	for _, e := range o.entries {
		if !e.done {
			kept = append(kept, e)
		}
	}
	for i := len(kept); i < len(o.entries); i++ {
		o.entries[i] = nil
	}
	o.entries = kept
	if o.running {
		return
	}
	now := time.Now()
	blocked := false
	var wake time.Time
	for _, e := range o.entries {
		if !e.ready {
			blocked = true
			continue
		}
		if e.started {
			continue
		}
		if !blocked || now.Sub(e.readyAt) >= o.overtake() {
			o.running = true
			e.started = true
			close(e.start)
			return
		}
		if t := e.readyAt.Add(o.overtake()); wake.IsZero() || t.Before(wake) {
			wake = t
		}
	}
	if !wake.IsZero() {
		if o.timer != nil {
			o.timer.Stop()
		}
		o.timer = time.AfterFunc(time.Until(wake), func() {
			o.mu.Lock()
			o.pumpLocked()
			o.mu.Unlock()
		})
	}
}
