package common

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/projectdiscovery/katana/pkg/utils/scope"
)

// withEmailField registers an email custom field for the test, the way the
// default field config does on a first run.
func withEmailField(t *testing.T) {
	t.Helper()
	output.CustomFieldsMap["cfwd_email"] = output.CustomFieldConfig{
		Name:         "cfwd_email",
		Type:         "regex",
		Part:         "body",
		CompileRegex: []*regexp.Regexp{regexp.MustCompile(`[a-z]+@[a-z]+\.[a-z]+`)},
	}
	t.Cleanup(func() { delete(output.CustomFieldsMap, "cfwd_email") })
}

// pageResponse is the response the crawl got for page, as the engines build it.
func pageResponse(t *testing.T, page *navigation.Request, body string) *navigation.Response {
	t.Helper()
	u, err := url.Parse(page.URL)
	if err != nil {
		t.Fatal(err)
	}
	reader, _ := goquery.NewDocumentFromReader(strings.NewReader(body))
	return &navigation.Response{
		Depth:        page.Depth + 1,
		RootHostname: page.RootHostname,
		Resp:         &http.Response{StatusCode: http.StatusOK, Request: &http.Request{Method: http.MethodGet, URL: u}, Header: http.Header{}},
		Body:         body,
		Reader:       reader,
		StatusCode:   http.StatusOK,
	}
}

// TestWithinDepthStillDeliversCustomFields covers a page inside the max depth
// whose body matches a custom field. Its fields are reported on the page's own
// result, and the carrier the parser builds for it is neither queued nor
// printed as a second result for the same page.
func TestWithinDepthStillDeliversCustomFields(t *testing.T) {
	withEmailField(t)
	shared, writer := newTestShared(3)
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	shared.Options.ScopeManager = sm
	q, _ := queue.New("depth-first")
	page := &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 1, RootHostname: "example.com"}
	shared.Enqueue(q, page)
	// the crawl writes the page's result, then enqueues what the parser found in it
	resp := pageResponse(t, page, "<html>contact a@b.c</html>")
	shared.Output(page, resp, nil)
	carrier := &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 2, CustomFields: map[string][]string{"cfwd_email": {"a@b.c"}}}
	shared.Enqueue(q, carrier)
	if len(writer.results) != 1 {
		t.Fatalf("page with a custom field was output %d times, want 1", len(writer.results))
	}
	if writer.results[0].Response != resp || writer.results[0].Error != "" {
		t.Fatalf("the one result is not the page's own: error %q", writer.results[0].Error)
	}
	if got := writer.results[0].Request.CustomFields["cfwd_email"]; len(got) != 1 || got[0] != "a@b.c" {
		t.Fatalf("custom fields not delivered on the page's result: %v", writer.results[0].Request.CustomFields)
	}
	if len(page.CustomFields) != 0 {
		t.Fatalf("the queued request was modified: %v", page.CustomFields)
	}
	// a carrier is not a request: only the page's own visit is queued
	if q.Len() != 1 {
		t.Fatalf("queue holds %d requests, want 1: the carrier must not be queued", q.Len())
	}
}

// TestPageAtMaxDepthKeepsItsCarrierReport covers a page at exactly the max
// depth: its carrier lands beyond the depth and is still the one report of its
// fields, so the page's result does not repeat them.
func TestPageAtMaxDepthKeepsItsCarrierReport(t *testing.T) {
	withEmailField(t)
	shared, writer := newTestShared(1)
	q, _ := queue.New("depth-first")
	page := &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 1, RootHostname: "example.com"}
	shared.Enqueue(q, page)
	shared.Output(page, pageResponse(t, page, "<html>contact a@b.c</html>"), nil)
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 2, CustomFields: map[string][]string{"cfwd_email": {"a@b.c"}}})
	if len(writer.results) != 2 {
		t.Fatalf("got %d results, want the page and its beyond-depth carrier", len(writer.results))
	}
	if len(writer.results[0].Request.CustomFields) != 0 {
		t.Fatalf("page at the max depth repeats its carrier's fields: %v", writer.results[0].Request.CustomFields)
	}
	if writer.results[1].Error != ErrMaxDepthReached.Error() {
		t.Fatalf("carrier beyond the max depth reported with %q", writer.results[1].Error)
	}
}

// TestWithinDepthCarrierIsNotOutOfScope covers -display-out-scope: the carrier
// is at a URL of the crawl's own target, so it is not an external endpoint.
func TestWithinDepthCarrierIsNotOutOfScope(t *testing.T) {
	shared, writer := newTestShared(3, func(o *types.Options) { o.DisplayOutScope = true })
	sm, _ := scope.NewManager(nil, nil, "rdn", false)
	shared.Options.ScopeManager = sm
	q, _ := queue.New("depth-first")
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 0, RootHostname: "example.com"})
	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "https://example.com/form", Depth: 1, CustomFields: map[string][]string{"email": {"a@b.c"}}})
	for _, r := range writer.results {
		if r.Error == ErrOutOfScope.Error() {
			t.Fatalf("carrier at a URL of the crawl's own target reported as out of scope")
		}
	}
	if q.Len() != 1 {
		t.Fatalf("queue holds %d requests, want 1: the carrier must not be queued", q.Len())
	}
}
