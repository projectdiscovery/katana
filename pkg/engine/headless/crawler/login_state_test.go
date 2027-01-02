package crawler

import (
	"sync"
	"testing"
)

func TestLoginStateConcurrent(t *testing.T) {
	c := &Crawler{}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			c.markLoggedIn("a.example")
			c.markLoginRejected()
		}()
		go func() {
			defer wg.Done()
			_ = c.canSignIn("https://b.example/login")
		}()
	}
	wg.Wait()
	loggedIn, rejected, host := c.loginState()
	if !loggedIn || !rejected || host != "a.example" {
		t.Fatalf("got %v %v %q", loggedIn, rejected, host)
	}
	if c.canSignIn("https://a.example/") {
		t.Fatal("rejected login must not sign in again")
	}
}
