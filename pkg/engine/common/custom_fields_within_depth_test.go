package common

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
)

// TestWithinDepthStillDeliversCustomFields covers the carrier a page inside the
// max depth produces. The parser leaves its root host name empty, and the
// carrier is not a request, so it must be reported without being validated as
// one: the page it belongs to was already visited in scope.
func TestWithinDepthStillDeliversCustomFields(t *testing.T) {
	shared, writer := newTestShared(3)
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	shared.Options.ScopeManager = sm
	q, _ := queue.New("depth-first")
	// the page itself is visited within max depth, consuming its URL in the unique filter
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 0, RootHostname: "example.com"})
	// the parser's custom-fields carrier for that page arrives at the child depth
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 1, CustomFields: map[string][]string{"email": {"a@b.c"}}})
	if len(writer.results) != 1 {
		t.Fatalf("custom-fields carrier within max depth was output %d times, want 1", len(writer.results))
	}
	if writer.results[0].Error != "" {
		t.Fatalf("in-depth carrier reported with error %q, want none", writer.results[0].Error)
	}
	if got := writer.results[0].Request.CustomFields["email"]; len(got) != 1 || got[0] != "a@b.c" {
		t.Fatalf("custom fields not delivered to output: %v", writer.results[0].Request.CustomFields)
	}
	// a carrier is not a request: only the page's own visit is queued
	if q.Len() != 1 {
		t.Fatalf("queue holds %d requests, want 1: the carrier must not be queued", q.Len())
	}
	// an identical carrier discovered again is still reported only once
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 1, CustomFields: map[string][]string{"email": {"a@b.c"}}})
	if len(writer.results) != 1 {
		t.Fatalf("identical carrier reported again: %d results", len(writer.results))
	}
}

// TestWithinDepthCarrierIsNotOutOfScope covers -display-out-scope: the carrier
// is reported at a URL of the crawl's own target, so it is not an external
// endpoint.
func TestWithinDepthCarrierIsNotOutOfScope(t *testing.T) {
	shared, writer := newTestShared(3, func(o *types.Options) { o.DisplayOutScope = true })
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	shared.Options.ScopeManager = sm
	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 0, RootHostname: "example.com"})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 1, CustomFields: map[string][]string{"email": {"a@b.c"}}})
	if len(writer.results) != 1 {
		t.Fatalf("in-scope carrier printed %d times with -display-out-scope, want 1", len(writer.results))
	}
	if writer.results[0].Error == ErrOutOfScope.Error() {
		t.Fatalf("carrier at a URL of the crawl's own target reported as out of scope")
	}
}
