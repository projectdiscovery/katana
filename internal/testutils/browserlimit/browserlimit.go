// Package browserlimit bounds how many browser e2e tests run at once so
// parallel tests do not starve Chrome on small CI runners.
package browserlimit

import (
	"runtime"
	"testing"
)

// maxParallel is how many browser e2e tests run at once. A browser test spends
// most of its time waiting on a page, not on a core, so the bound follows the
// machine: two slots leave a four-core runner half idle, which is how the
// Windows job ran out of its ten minutes on a suite that never used the other
// half. Four is the ceiling, and two the floor, so a small machine keeps the
// headroom the short page timeouts need.
var maxParallel = func() int {
	cores := runtime.NumCPU()
	if cores < 2 {
		return 2
	}
	if cores > 4 {
		return 4
	}
	return cores
}()

var slots = make(chan struct{}, maxParallel)

// Acquire blocks until a browser test slot is free. The slot is released when
// t finishes.
func Acquire(t *testing.T) {
	t.Helper()
	release := acquire()
	t.Cleanup(release)
}

func acquire() func() {
	slots <- struct{}{}
	return func() { <-slots }
}
