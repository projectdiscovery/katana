package queue

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
)

// Queue is a queue that implements bucket based depth-first
// or breadth-first queue.
//
// The breadth-first queues allow defining scores on whose
// basis the bucket is distributed.  Lower scores are picked up first, and
// higher scores which have a greater chance of being just random
// noise are picked up later in depth first.
//
// Depth-first queue uses a simple stack for LIFO operations and distributes
// items as they come in.
type Queue struct {
	sync.Mutex
	Strategy      Strategy
	stack         *stack
	priorityQueue *priorityQueue
	// inProgress counts popped items whose Done is pending; they may still push
	inProgress atomic.Int64
	// active holds the items handed out and not yet released with DoneItem.
	// It is nil until EnableTracking is called.
	active map[interface{}]struct{}
	wake   chan struct{}
}

// New creates a new queue from the type specified.
func New(strategyName string) (*Queue, error) {
	strategy, ok := strategiesMap[strategyName]
	if !ok {
		return nil, errors.New("unsupported strategy")
	}

	queue := &Queue{
		Strategy:      strategy,
		stack:         newStack(),
		priorityQueue: newPriorityQueue(),
		wake:          make(chan struct{}, 1),
	}

	return queue, nil
}

// Len returns the number of items in queue.
func (q *Queue) Len() int {
	q.Lock()
	defer q.Unlock()

	switch q.Strategy {
	case BreadthFirst, Priority:
		return q.priorityQueue.Len()
	case DepthFirst:
		return q.stack.Len()
	}

	return 0
}

// Push pushes an element with an optional priority into the queue.
func (q *Queue) Push(x interface{}, priority int) {
	q.Lock()
	switch q.Strategy {
	case BreadthFirst, Priority:
		q.priorityQueue.Push(x, priority)
	case DepthFirst:
		q.stack.Push(x)
	}
	q.Unlock()
	q.signal()
}

// EnableTracking makes the queue remember the items it hands out until they
// are released with DoneItem, so Snapshot can report requests that were popped
// but not finished. Without it Done is the only bookkeeping and nothing is kept.
func (q *Queue) EnableTracking() {
	q.Lock()
	defer q.Unlock()
	if q.active == nil {
		q.active = make(map[interface{}]struct{})
	}
}

// DoneItem is Done for an item of a tracking queue: it also stops tracking it.
func (q *Queue) DoneItem(item interface{}) {
	q.Lock()
	delete(q.active, item)
	q.Unlock()
	q.Done()
}

// Snapshot returns the items waiting in the queue and the tracked items that
// were handed out and are not finished, taken together under one lock so an
// item is never missing from both. It does not remove anything.
func (q *Queue) Snapshot() (pending, active []interface{}) {
	q.Lock()
	defer q.Unlock()
	switch q.Strategy {
	case BreadthFirst, Priority:
		for _, it := range *q.priorityQueue.itemHeap {
			pending = append(pending, it.value)
		}
	case DepthFirst:
		for e := q.stack.ll.Front(); e != nil; e = e.Next() {
			pending = append(pending, e.Value)
		}
	}
	for it := range q.active {
		active = append(active, it)
	}
	return pending, active
}

// Done marks an item received from Pop as finished, after it has pushed
// everything it found. Pop closes once the queue is empty and every
// received item is done.
func (q *Queue) Done() {
	q.inProgress.Add(-1)
	q.signal()
}

func (q *Queue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// Pop pops elements from the queue (backward-compatible, no context).
func (q *Queue) Pop() chan interface{} {
	return q.PopWithContext(context.Background())
}

// PopWithContext pops elements from the queue, respecting context cancellation.
// If ctx is nil, context.Background() is used. Call Done for every received item.
func (q *Queue) PopWithContext(ctx context.Context) chan interface{} {
	if ctx == nil {
		ctx = context.Background()
	}
	items := make(chan interface{})

	go func() {
		defer close(items)
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}

			// read before popping: if nothing was in progress and the queue is
			// empty, nothing can push anymore
			idle := q.inProgress.Load() == 0
			var item interface{}
			q.Lock()
			switch q.Strategy {
			case BreadthFirst, Priority:
				item = q.priorityQueue.Pop()
			case DepthFirst:
				item = q.stack.Pop()
			}
			if item != nil && q.active != nil {
				q.active[item] = struct{}{}
			}
			q.Unlock()

			if item == nil {
				if idle {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-q.wake:
				}
				continue
			}

			q.inProgress.Add(1)
			// NOTE: if ctx is cancelled during this send, the popped item is
			// discarded. This is acceptable because cancellation means the crawl
			// is shutting down and no consumer will process it.
			select {
			case <-ctx.Done():
				return
			case items <- item:
			}
		}
	}()

	return items
}
