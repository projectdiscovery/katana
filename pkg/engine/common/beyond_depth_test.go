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
}

func TestEnqueueDeliversCustomFieldsWithinDepthUnderDefaultScope(t *testing.T) {
	t.Run("outputs carrier without re-queuing", func(t *testing.T) {
		shared, writer := newTestShared(3)
		sm, err := scope.NewManager(nil, nil, "rdn", false)
		if err != nil {
			t.Fatalf("scope.NewManager: %v", err)
		}
		shared.Options.ScopeManager = sm
		q, _ := queue.New("depth-first")

		// The page itself was queued for a visit, consuming its URL in UniqueFilter.
		shared.Enqueue(q, &navigation.Request{
			Method:       http.MethodGet,
			URL:          "https://example.com/form",
			Depth:        1,
			RootHostname: "example.com",
		})
		if q.Len() != 1 {
			t.Fatalf("expected seed page to be queued, got %d", q.Len())
		}

		carrier := &navigation.Request{
			Method:       http.MethodGet,
			URL:          "https://example.com/form",
			Depth:        2,
			RootHostname: "example.com",
			CustomFields: map[string][]string{"email": {"a@b.c"}},
		}
		shared.Enqueue(q, carrier)

		if q.Len() != 1 {
			t.Fatalf("custom-fields carrier was queued for re-fetch: queue len = %d, want 1", q.Len())
		}
		if len(writer.results) != 1 || writer.results[0].Error != "" {
			t.Fatalf("expected 1 custom-fields output without error, got %d results (%+v)", len(writer.results), writer.results)
		}
		if got := writer.results[0].Request.CustomFields["email"]; len(got) != 1 || got[0] != "a@b.c" {
			t.Fatalf("custom fields not delivered to output: %v", writer.results[0].Request.CustomFields)
		}

		// Re-discovering the same carrier is deduped and still does not queue.
		shared.Enqueue(q, carrier)
		if q.Len() != 1 || len(writer.results) != 1 {
			t.Fatalf("duplicate carrier queue=%d results=%d, want 1 and 1", q.Len(), len(writer.results))
		}

		// Out-of-scope carrier is not output without DisplayOutScope.
		shared.Enqueue(q, &navigation.Request{
			Method:       http.MethodGet,
			URL:          "https://other.org/form",
			Depth:        2,
			RootHostname: "example.com",
			CustomFields: map[string][]string{"email": {"x@other.org"}},
		})
		if q.Len() != 1 || len(writer.results) != 1 {
			t.Fatalf("out-of-scope carrier queue=%d results=%d, want 1 and 1", q.Len(), len(writer.results))
		}
	})

	t.Run("delivers carrier even when max-domain-pages is reached", func(t *testing.T) {
		shared, writer := newTestShared(3, func(o *types.Options) {
			o.MaxDomainPages = 1
		})
		sm, err := scope.NewManager(nil, nil, "rdn", false)
		if err != nil {
			t.Fatalf("scope.NewManager: %v", err)
		}
		shared.Options.ScopeManager = sm
		q, _ := queue.New("depth-first")

		shared.DomainCounter("example.com").Add(1)
		shared.Enqueue(q, &navigation.Request{
			Method:       http.MethodGet,
			URL:          "https://example.com/form",
			Depth:        2,
			RootHostname: "example.com",
			CustomFields: map[string][]string{"email": {"a@b.c"}},
		})
		if q.Len() != 0 {
			t.Fatalf("carrier must not be queued: queue len = %d", q.Len())
		}
		if len(writer.results) != 1 || writer.results[0].Error != "" {
			t.Fatalf("expected 1 custom-fields output at domain page cap, got %d", len(writer.results))
		}
	})
}

func TestCarriersWithDifferentFieldsAtOneURLEachReport(t *testing.T) {
	// a page and a form submitted to it both yield GET carriers at the page URL
	for _, depth := range []int{2, 4} {
		shared, writer := newTestShared(3)
		q, _ := queue.New("depth-first")
		for _, value := range []string{"get", "post", "get"} {
			shared.Enqueue(q, &navigation.Request{
				Method:       http.MethodGet,
				URL:          "https://example.com/form",
				Depth:        depth,
				CustomFields: map[string][]string{"token": {value}},
			})
		}
		if q.Len() != 0 {
			t.Fatalf("depth %d: carrier queued: %d", depth, q.Len())
		}
		if len(writer.results) != 2 {
			t.Fatalf("depth %d: results = %d, want one per distinct field payload", depth, len(writer.results))
		}
		if got := writer.results[1].Request.CustomFields["token"]; len(got) != 1 || got[0] != "post" {
			t.Fatalf("depth %d: second payload not reported: %v", depth, got)
		}
	}
}

func TestCustomFieldsCarrierDeduplicatesPerValue(t *testing.T) {
	shared, writer := newTestShared(3)
	q, _ := queue.New("depth-first")

	// Simulates hybrid mode: network body and rendered DOM share an already
	// reported email while differing in another value or field on the same URL.
	first := &navigation.Request{
		Method: http.MethodGet,
		URL:    "https://example.com/page",
		Depth:  2,
		CustomFields: map[string][]string{
			"email": {"a@example.com", "a@example.com"},
			"token": {"net-1"},
		},
	}
	shared.Enqueue(q, first)

	second := &navigation.Request{
		Method: http.MethodGet,
		URL:    "https://example.com/page",
		Depth:  2,
		CustomFields: map[string][]string{
			"email": {"a@example.com", "b@example.com"},
			"token": {"net-1", "dom-2"},
		},
	}
	shared.Enqueue(q, second)

	// Re-emitting only values already seen produces no output.
	shared.Enqueue(q, &navigation.Request{
		Method: http.MethodGet,
		URL:    "https://example.com/page",
		Depth:  2,
		CustomFields: map[string][]string{
			"email": {"a@example.com", "b@example.com"},
			"token": {"dom-2"},
		},
	})

	// The same value discovered on a different URL still reports.
	shared.Enqueue(q, &navigation.Request{
		Method: http.MethodGet,
		URL:    "https://example.com/other",
		Depth:  2,
		CustomFields: map[string][]string{
			"email": {"a@example.com"},
		},
	})

	if q.Len() != 0 {
		t.Fatalf("carriers must not be queued: queue len = %d", q.Len())
	}
	if len(writer.results) != 3 {
		t.Fatalf("results = %d, want 3 (network, unseen DOM delta, other URL)", len(writer.results))
	}
	if got := writer.results[0].Request.CustomFields["email"]; len(got) != 1 || got[0] != "a@example.com" {
		t.Fatalf("first carrier email = %v, want [a@example.com]", got)
	}
	if got := writer.results[0].Request.CustomFields["token"]; len(got) != 1 || got[0] != "net-1" {
		t.Fatalf("first carrier token = %v, want [net-1]", got)
	}
	if got := writer.results[1].Request.CustomFields["email"]; len(got) != 1 || got[0] != "b@example.com" {
		t.Fatalf("second carrier re-emitted reported email: %v, want [b@example.com]", got)
	}
	if got := writer.results[1].Request.CustomFields["token"]; len(got) != 1 || got[0] != "dom-2" {
		t.Fatalf("second carrier re-emitted reported token: %v, want [dom-2]", got)
	}
	if got := writer.results[2].Request.CustomFields["email"]; len(got) != 1 || got[0] != "a@example.com" {
		t.Fatalf("other URL carrier email = %v, want [a@example.com]", got)
	}
	// Caller's carrier maps must not be mutated in place.
	if len(second.CustomFields["email"]) != 2 || len(second.CustomFields["token"]) != 2 {
		t.Fatalf("caller CustomFields mutated in place: %v", second.CustomFields)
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
