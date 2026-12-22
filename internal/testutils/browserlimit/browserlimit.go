// Package browserlimit bounds how many browser e2e tests run at once so
// parallel tests do not starve Chrome on small CI runners.
package browserlimit

import "testing"

// maxParallel leaves enough headroom for a shared Chrome and a crawl to meet
// short page timeouts on four-core runners.
const maxParallel = 2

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
