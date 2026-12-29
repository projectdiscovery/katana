package browser

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func runDirect(f func()) { f() }

func TestOrderedRunnerSlowEntryDoesNotHoldLaterOnesAndIsNotDropped(t *testing.T) {
	o := &orderedRunner{bound: 50 * time.Millisecond}
	release := make(chan struct{})
	var mu sync.Mutex
	var got []string
	add := func(s string) {
		mu.Lock()
		got = append(got, s)
		mu.Unlock()
	}
	// each later entry prepares only once the one before it has reported, so the
	// three are ready in submission order whatever the scheduler does. A prepare
	// that is still running holds its place until the bound, so an entry ready
	// later than one submitted after it may legitimately be overtaken, which is
	// the overtake the next test pins on its own.
	aDone := make(chan struct{})
	bDone := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(4)
	o.submit(func() func() {
		<-release
		return func() { add("slow") }
	}, runDirect, wg.Done)
	o.submit(func() func() {
		return func() {
			add("a")
			close(aDone)
		}
	}, runDirect, wg.Done)
	o.submit(func() func() {
		<-aDone
		return func() {
			add("b")
			close(bDone)
		}
	}, runDirect, wg.Done)
	o.submit(func() func() {
		<-bDone
		return func() { add("c") }
	}, runDirect, wg.Done)

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) == 3
	}, 2*time.Second, 5*time.Millisecond, "later results must be reported without waiting for the slow one")
	mu.Lock()
	require.Equal(t, []string{"a", "b", "c"}, got)
	mu.Unlock()

	close(release)
	wg.Wait()
	require.Equal(t, []string{"a", "b", "c", "slow"}, got)
}

// an entry whose prepare is still running holds its place only for the bound: a
// later entry that has been ready for longer runs first, and the slow one runs
// when it is ready and no callback is running
func TestOrderedRunnerLetsALaterEntryOvertakeAfterTheBound(t *testing.T) {
	o := &orderedRunner{bound: 20 * time.Millisecond}
	var mu sync.Mutex
	var got []string
	add := func(s string) {
		mu.Lock()
		got = append(got, s)
		mu.Unlock()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	o.submit(func() func() {
		// the prepare is still running well past the bound, as a body fetch is
		time.Sleep(200 * time.Millisecond)
		return func() { add("slow") }
	}, runDirect, wg.Done)
	o.submit(func() func() { return func() { add("quick") } }, runDirect, wg.Done)

	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) == 1 && got[0] == "quick"
	}, time.Second, 5*time.Millisecond, "an entry ready past the bound must not wait for a prepare that is still running")

	wg.Wait()
	mu.Lock()
	require.Equal(t, []string{"quick", "slow"}, got)
	mu.Unlock()
}

func TestOrderedRunnerKeepsPauseOrderWhenAllReady(t *testing.T) {
	o := &orderedRunner{bound: time.Hour}
	gate := make(chan struct{})
	var mu sync.Mutex
	var got []int
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		o.submit(func() func() {
			<-gate
			return func() {
				mu.Lock()
				got = append(got, i)
				mu.Unlock()
			}
		}, runDirect, wg.Done)
	}
	close(gate)
	wg.Wait()
	require.Equal(t, []int{0, 1, 2, 3, 4}, got)
}

func TestOrderedRunnerRunsOneCallbackAtATime(t *testing.T) {
	o := &orderedRunner{bound: 10 * time.Millisecond}
	release := make(chan struct{})
	var active, maxActive atomic.Int32
	call := func() func() {
		return func() {
			n := active.Add(1)
			for {
				m := maxActive.Load()
				if n <= m || maxActive.CompareAndSwap(m, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			active.Add(-1)
		}
	}
	var wg sync.WaitGroup
	wg.Add(6)
	o.submit(func() func() { <-release; return call() }, runDirect, wg.Done)
	for i := 0; i < 5; i++ {
		o.submit(call, runDirect, wg.Done)
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()
	require.EqualValues(t, 1, maxActive.Load())
}

func TestOrderedRunnerWaitsForRunningCallback(t *testing.T) {
	o := &orderedRunner{bound: 10 * time.Millisecond}
	block := make(chan struct{})
	started := make(chan struct{})
	var second atomic.Bool
	var wg sync.WaitGroup
	wg.Add(2)
	o.submit(func() func() {
		return func() {
			close(started)
			<-block
		}
	}, runDirect, wg.Done)
	<-started
	o.submit(func() func() { return func() { second.Store(true) } }, runDirect, wg.Done)
	time.Sleep(100 * time.Millisecond)
	require.False(t, second.Load(), "a running callback must be waited for")
	close(block)
	wg.Wait()
	require.True(t, second.Load())
}
