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

func TestOutOfScopeShownOnceAcrossDepthsWithinFirst(t *testing.T) {
	shared, writer := newTestShared(1, func(o *types.Options) { o.DisplayOutScope = true })
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	shared.Options.ScopeManager = sm
	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://other.org/x", Depth: 1, RootHostname: "example.com"})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://other.org/x", Depth: 2, RootHostname: "example.com"})
	if len(writer.results) != 1 || writer.results[0].Error != ErrOutOfScope.Error() {
		t.Fatalf("out-of-scope URL linked within and beyond depth printed %d times, want 1", len(writer.results))
	}
}

func TestOutOfScopeShownOnceAcrossDepthsBeyondFirst(t *testing.T) {
	shared, writer := newTestShared(1, func(o *types.Options) { o.DisplayOutScope = true })
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	shared.Options.ScopeManager = sm
	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://other.org/x", Depth: 2, RootHostname: "example.com"})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://other.org/x", Depth: 1, RootHostname: "example.com"})
	if len(writer.results) != 1 || writer.results[0].Error != ErrOutOfScope.Error() {
		t.Fatalf("out-of-scope URL linked beyond and within depth printed %d times, want 1", len(writer.results))
	}
}

func TestBeyondDepthUsesDiskBackedFilterWithoutBlockingVisits(t *testing.T) {
	shared, writer := newTestShared(1)
	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/later", Depth: 2})
	if len(writer.results) != 1 || writer.results[0].Error != ErrMaxDepthReached.Error() {
		t.Fatalf("expected 1 beyond-depth result, got %d", len(writer.results))
	}
	if shared.Options.UniqueFilter.HasURL("https://example.com/later") {
		t.Fatalf("beyond-depth report must not consume the raw URL in UniqueFilter")
	}
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/later", Depth: 1})
	if q.Len() != 1 {
		t.Fatalf("URL reported beyond depth was not queued when later found at valid depth")
	}
}

func TestBeyondDepthStillDeliversCustomFields(t *testing.T) {
	shared, writer := newTestShared(1)
	q, _ := queue.New("depth-first")
	// the page itself was visited, consuming its URL in the unique filter
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 1})
	// the parser's custom-fields carrier for that page arrives beyond max depth
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 2, CustomFields: map[string][]string{"email": {"a@b.c"}}})
	if len(writer.results) != 1 || writer.results[0].Error != ErrMaxDepthReached.Error() {
		t.Fatalf("custom-fields carrier beyond max depth was output %d times, want 1 max-depth report", len(writer.results))
	}
	if got := writer.results[0].Request.CustomFields["email"]; len(got) != 1 || got[0] != "a@b.c" {
		t.Fatalf("custom fields not delivered to output: %v", writer.results[0].Request.CustomFields)
	}
	// an identical carrier discovered again is still reported only once
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 2, CustomFields: map[string][]string{"email": {"a@b.c"}}})
	if len(writer.results) != 1 {
		t.Fatalf("identical carrier reported again: %d results", len(writer.results))
	}
	// a carrier for the same URL with distinct custom fields beyond max depth is also reported
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 2, CustomFields: map[string][]string{"email": {"b@b.c"}}})
	if len(writer.results) != 2 {
		t.Fatalf("distinct carrier beyond max depth should also be reported: %d results", len(writer.results))
	}
	// same fields in different slice order deduplicate to the same identity
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 2, CustomFields: map[string][]string{"email": {"a@b.c", "x@y.z"}}})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 2, CustomFields: map[string][]string{"email": {"x@y.z", "a@b.c"}}})
	if len(writer.results) != 3 {
		t.Fatalf("reordered duplicate custom fields should deduplicate: %d results", len(writer.results))
	}
	// beyond-depth error does not suppress the same fields when later emitted in scope
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 1, CustomFields: map[string][]string{"email": {"a@b.c"}}})
	if len(writer.results) != 4 || writer.results[3].Error != "" {
		t.Fatalf("in-scope carrier after beyond-depth report should still emit: %d results", len(writer.results))
	}
}

func TestInScopeCustomFieldsEmittedOnceWithoutRequeueing(t *testing.T) {
	shared, writer := newTestShared(3)
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	shared.Options.ScopeManager = sm
	q, _ := queue.New("depth-first")

	// the page itself is queued once within max depth
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 1, RootHostname: "example.com"})
	if q.Len() != 1 {
		t.Fatalf("expected initial page to be queued once, got %d", q.Len())
	}

	// custom-fields carrier for the same in-scope page writes to output without re-queueing
	carrier := &navigation.Request{
		Method:       http.MethodGet,
		URL:          "https://example.com/form",
		Depth:        1,
		RootHostname: "example.com",
		CustomFields: map[string][]string{"email": {"a@b.c"}},
	}
	shared.Enqueue(q, carrier)
	if q.Len() != 1 {
		t.Fatalf("custom-fields carrier must not re-queue the page, got queue len %d", q.Len())
	}
	if len(writer.results) != 1 || writer.results[0].Error != "" {
		t.Fatalf("expected 1 non-error output for custom fields, got %d results (err=%v)", len(writer.results), writer.results)
	}
	if got := writer.results[0].Request.CustomFields["email"]; len(got) != 1 || got[0] != "a@b.c" {
		t.Fatalf("custom fields not delivered to output: %v", writer.results[0].Request.CustomFields)
	}

	// duplicate carrier is deduplicated under the fields key
	shared.Enqueue(q, carrier)
	if q.Len() != 1 || len(writer.results) != 1 {
		t.Fatalf("duplicate carrier should not re-queue or duplicate output: q=%d out=%d", q.Len(), len(writer.results))
	}

	// carrier for the same URL with new extracted values is still emitted
	updated := &navigation.Request{
		Method:       http.MethodGet,
		URL:          "https://example.com/form",
		Depth:        1,
		RootHostname: "example.com",
		CustomFields: map[string][]string{"email": {"b@b.c"}},
	}
	shared.Enqueue(q, updated)
	if q.Len() != 1 || len(writer.results) != 2 {
		t.Fatalf("carrier with distinct custom fields should emit without re-queueing: q=%d out=%d", q.Len(), len(writer.results))
	}

	// carrier still emits when the domain counter is already at MaxDomainPages
	shared.Options.Options.MaxDomainPages = 1
	shared.DomainCounter("example.com").Store(1)
	atCap := &navigation.Request{
		Method:       http.MethodGet,
		URL:          "https://example.com/form",
		Depth:        1,
		RootHostname: "example.com",
		CustomFields: map[string][]string{"email": {"c@b.c"}},
	}
	shared.Enqueue(q, atCap)
	if q.Len() != 1 || len(writer.results) != 3 {
		t.Fatalf("carrier should emit even when domain counter is at MaxDomainPages: q=%d out=%d", q.Len(), len(writer.results))
	}
}

func TestOutOfScopeDiscoveryDoesNotSuppressLaterEligibleReport(t *testing.T) {
	shared, writer := newTestShared(1)
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	shared.Options.ScopeManager = sm
	q, _ := queue.New("depth-first")
	// target A's crawl sees the URL out of scope at a valid depth
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://b.com/x", Depth: 1, RootHostname: "a.com"})
	// target B's crawl finds the same URL, in scope for B, beyond the max depth
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://b.com/x", Depth: 2, RootHostname: "b.com"})
	if len(writer.results) != 1 || writer.results[0].Error != ErrMaxDepthReached.Error() {
		t.Fatalf("eligible beyond-depth report for another target was suppressed: %d results", len(writer.results))
	}
}

func TestBeyondDepthKeepsDistinctPutEndpointsApart(t *testing.T) {
	shared, writer := newTestShared(1)
	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPut, URL: "https://example.com/a", Depth: 2})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPatch, URL: "https://example.com/b", Depth: 2})
	if len(writer.results) != 2 {
		t.Fatalf("distinct PUT/PATCH endpoints beyond max depth reported %d times, want 2", len(writer.results))
	}
	// the same PUT again is still deduped
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPut, URL: "https://example.com/a", Depth: 2})
	if len(writer.results) != 2 {
		t.Fatalf("same PUT reported again: %d results", len(writer.results))
	}
}

func TestBeyondDepthPutAfterValidDepthPutNotSuppressed(t *testing.T) {
	shared, writer := newTestShared(1)
	q, _ := queue.New("depth-first")
	// Enqueuing a non-GET/POST request stores "" in UniqueFilter; a later
	// beyond-depth PUT must not be suppressed by HasURL("").
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPut, URL: "https://example.com/valid", Depth: 1})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPut, URL: "https://example.com/deep", Depth: 2})
	if len(writer.results) != 1 || writer.results[0].Request.URL != "https://example.com/deep" {
		t.Fatalf("beyond-depth PUT after valid-depth PUT was suppressed: got %d results", len(writer.results))
	}
}

func TestOutOfScopeKeepsDistinctPutEndpointsApart(t *testing.T) {
	shared, writer := newTestShared(1, func(o *types.Options) { o.DisplayOutScope = true })
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	shared.Options.ScopeManager = sm
	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPut, URL: "https://other.org/a", Depth: 1, RootHostname: "example.com"})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPatch, URL: "https://other.org/b", Depth: 2, RootHostname: "example.com"})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPut, URL: "https://other.org/a", Depth: 2, RootHostname: "example.com"})
	if len(writer.results) != 2 {
		t.Fatalf("distinct out-of-scope PUT/PATCH endpoints reported %d times, want 2", len(writer.results))
	}
}

func TestBeyondDepthAndOutOfScopeSeparateMethodsOnSameURL(t *testing.T) {
	shared, writer := newTestShared(1)
	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPost, URL: "https://example.com/item", Depth: 2})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPut, URL: "https://example.com/item", Depth: 2})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPatch, URL: "https://example.com/item", Depth: 2})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodDelete, URL: "https://example.com/item", Depth: 2})
	if len(writer.results) != 4 {
		t.Fatalf("expected 4 beyond-depth reports for POST/PUT/PATCH/DELETE on same URL, got %d", len(writer.results))
	}

	// Out-of-scope reporting must also keep methods on the same URL distinct.
	oosShared, oosWriter := newTestShared(1, func(o *types.Options) { o.DisplayOutScope = true })
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	oosShared.Options.ScopeManager = sm
	oosQ, _ := queue.New("depth-first")
	oosShared.Enqueue(oosQ, &navigation.Request{Method: http.MethodPost, URL: "https://other.org/item", Depth: 1, RootHostname: "example.com"})
	oosShared.Enqueue(oosQ, &navigation.Request{Method: http.MethodPut, URL: "https://other.org/item", Depth: 1, RootHostname: "example.com"})
	if len(oosWriter.results) != 2 {
		t.Fatalf("expected 2 out-of-scope reports for POST and PUT on same URL, got %d", len(oosWriter.results))
	}
}

func TestBeyondDepthHasURLMatchesMethodAwareKey(t *testing.T) {
	shared, writer := newTestShared(1)
	q, _ := queue.New("depth-first")

	// Already queued PUT at valid depth must suppress a duplicate beyond-depth PUT.
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPut, URL: "https://example.com/item", Depth: 1})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPut, URL: "https://example.com/item", Depth: 2})
	if len(writer.results) != 0 {
		t.Fatalf("already-queued PUT was wrongly reported at depth 2: got %d results", len(writer.results))
	}

	// Valid-depth POST must not suppress an unvisited beyond-depth DELETE on the same URL.
	shared.Enqueue(q, &navigation.Request{Method: http.MethodPost, URL: "https://example.com/other", Depth: 1})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodDelete, URL: "https://example.com/other", Depth: 2})
	if len(writer.results) != 1 || writer.results[0].Request.Method != http.MethodDelete {
		t.Fatalf("unvisited beyond-depth DELETE was suppressed by POST: got %d results", len(writer.results))
	}
}
