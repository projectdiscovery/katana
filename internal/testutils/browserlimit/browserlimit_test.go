package browserlimit

import (
	"testing"
	"time"
)

func TestAcquireBlocksAtLimit(t *testing.T) {
	held := make([]func(), 0, maxParallel)
	for i := 0; i < maxParallel; i++ {
		held = append(held, acquire())
	}
	defer func() {
		for _, release := range held {
			release()
		}
	}()

	acquired := make(chan struct{})
	done := make(chan struct{})
	released := make(chan struct{})
	go func() {
		release := acquire()
		close(acquired)
		<-done
		release()
		close(released)
	}()

	select {
	case <-acquired:
		t.Fatal("acquire returned while every slot was held")
	case <-time.After(100 * time.Millisecond):
	}

	held[0]()
	held = held[1:]
	select {
	case <-acquired:
	case <-time.After(time.Second):
		t.Fatal("blocked acquire did not return after a slot was released")
	}

	close(done)
	select {
	case <-released:
	case <-time.After(time.Second):
		t.Fatal("released slot was not returned")
	}
}
