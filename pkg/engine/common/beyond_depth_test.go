package common

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
)

func TestBeyondDepthOutputsEachURLOnce(t *testing.T) {
	shared, writer := newTestShared(1)
	q, _ := queue.New("depth-first")
	for i := 0; i < 3; i++ {
		shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/deep", Depth: 2, Source: "https://example.com/p" + string(rune('a'+i))})
	}
	if len(writer.results) != 1 {
		t.Fatalf("same URL found 3 times beyond max depth was output %d times, want 1", len(writer.results))
	}
}

func TestBeyondDepthRespectsScope(t *testing.T) {
	shared, writer := newTestShared(1)
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	shared.Options.ScopeManager = sm
	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://other.org/deep", Depth: 2, RootHostname: "example.com"})
	if len(writer.results) != 0 {
		t.Fatalf("out-of-scope URL beyond max depth was output without display-out-scope")
	}
}

func TestBeyondDepthOutScopeShownOnceWhenRequested(t *testing.T) {
	shared, writer := newTestShared(1, func(o *types.Options) { o.DisplayOutScope = true })
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	shared.Options.ScopeManager = sm
	q, _ := queue.New("depth-first")
	for i := 0; i < 2; i++ {
		shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://other.org/deep", Depth: 2, RootHostname: "example.com"})
	}
	if len(writer.results) != 1 || writer.results[0].Error != ErrOutOfScope.Error() {
		t.Fatalf("results = %d, want 1 out-of-scope result", len(writer.results))
	}
}

func TestBeyondDepthSkipsURLAlreadyEnqueued(t *testing.T) {
	shared, writer := newTestShared(1)
	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/both", Depth: 1})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/both", Depth: 2})
	if len(writer.results) != 0 {
		t.Fatalf("URL already queued for a visit was also output as beyond max depth")
	}
}
