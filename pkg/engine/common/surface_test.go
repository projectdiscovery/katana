package common

import (
	"context"
	"mime/multipart"
	"net/url"
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

func req(method, url, tag, body string) *navigation.Request {
	return &navigation.Request{Method: method, URL: url, Tag: tag, Body: body}
}

func TestSurfaceTrackerCountsPathsParamsAndForms(t *testing.T) {
	tracker := newSurfaceTracker(2)

	// the first page adds surface, so it is never stale
	require.False(t, tracker.Observe([]*navigation.Request{
		req("GET", "https://example.com/a", "a", ""),
		req("GET", "https://example.com/b?id=1", "a", ""),
	}, nil))

	// repeating known paths and parameter names adds nothing
	require.False(t, tracker.Observe([]*navigation.Request{
		req("GET", "https://example.com/a", "a", ""),
		req("GET", "https://example.com/b?id=2", "a", ""),
	}, nil))
	require.True(t, tracker.Observe([]*navigation.Request{
		req("GET", "https://EXAMPLE.com/a", "a", ""),
	}, nil), "the second stale page exhausts a limit of 2")

	// a new parameter name on a known path is new surface again
	require.False(t, tracker.Observe([]*navigation.Request{
		req("GET", "https://example.com/a?q=x", "a", ""),
	}, nil))
	// so is a form posted to a known path
	require.False(t, tracker.Observe([]*navigation.Request{
		req("POST", "https://example.com/a", "form", "name=1"),
	}, nil))
}

func TestSurfaceTrackerIgnoresOutOfScope(t *testing.T) {
	tracker := newSurfaceTracker(1)
	require.False(t, tracker.Observe([]*navigation.Request{req("GET", "https://example.com/a", "a", "")}, nil))
	inScope := func(nr *navigation.Request) bool { return nr.URL != "https://other.com/x" }
	require.True(t, tracker.Observe([]*navigation.Request{req("GET", "https://other.com/x", "a", "")}, inScope))
}

func TestSurfaceTrackerReadsMultipartFields(t *testing.T) {
	var sb strings.Builder
	writer := multipart.NewWriter(&sb)
	require.NoError(t, writer.WriteField("title", "x"))
	require.NoError(t, writer.WriteField("avatar", "y"))
	require.NoError(t, writer.Close())
	post := func(fields string) *navigation.Request {
		return &navigation.Request{Method: "POST", URL: "https://example.com/upload", Tag: "form", Body: fields,
			Headers: map[string]string{"Content-Type": writer.FormDataContentType()}}
	}

	tracker := newSurfaceTracker(1)
	require.False(t, tracker.Observe([]*navigation.Request{post(sb.String())}, nil))
	require.Contains(t, tracker.seen, "param:title")
	require.Contains(t, tracker.seen, "param:avatar")

	// a field the known form did not have before is new surface
	var more strings.Builder
	writer = multipart.NewWriter(&more)
	require.NoError(t, writer.WriteField("title", "x"))
	require.NoError(t, writer.WriteField("caption", "z"))
	require.NoError(t, writer.Close())
	require.False(t, tracker.Observe([]*navigation.Request{post(more.String())}, nil))
	require.Contains(t, tracker.seen, "param:caption")
}

func TestSurfaceTrackerCountsDiscoveriesForTheVisitedPage(t *testing.T) {
	tracker := newSurfaceTracker(1)
	require.False(t, tracker.Observe([]*navigation.Request{req("GET", "https://example.com/a", "a", "")}, nil))

	// a page whose links are all known, but whose subresource found a new path
	tracker.Add([]*navigation.Request{req("GET", "https://example.com/hidden", "link", "")}, nil)
	require.False(t, tracker.Observe([]*navigation.Request{req("GET", "https://example.com/a", "a", "")}, nil))
	// the next page adds nothing at all
	require.True(t, tracker.Observe([]*navigation.Request{req("GET", "https://example.com/a", "a", "")}, nil))
}

func TestObservePageReportsEarlierCancellation(t *testing.T) {
	shared := &Shared{Options: &types.CrawlerOptions{Options: &types.Options{StalePages: 1}}}
	newSession := func() *CrawlSession {
		ctx, cancel := context.WithCancel(context.Background())
		u, _ := url.Parse("https://example.com")
		return &CrawlSession{Ctx: ctx, CancelFunc: cancel, URL: u, surface: newSurfaceTracker(1)}
	}

	// a stale stop that ends the crawl first finishes normally
	session := newSession()
	require.True(t, shared.ObservePage(session, nil))
	require.NoError(t, session.Err())
	require.Error(t, session.Ctx.Err(), "the crawl was stopped")

	// a crawl ended by the caller first keeps its cause
	session = newSession()
	session.CancelFunc()
	require.True(t, shared.ObservePage(session, nil))
	require.ErrorIs(t, session.Err(), context.Canceled)
}

// A body that is not a form names no parameter. Reading a JSON document as a
// query string made the whole payload one parameter, so every distinct payload
// looked like new surface and -stale-pages never stopped.
func TestSurfaceBodyParamNamesFollowContentType(t *testing.T) {
	jsonBody := &navigation.Request{Method: "POST", URL: "https://example.com/api", Body: `{"a":1,"b":2}`, Headers: map[string]string{"Content-Type": "application/json"}}
	require.Empty(t, bodyParamNames(jsonBody))

	urlencoded := &navigation.Request{Method: "POST", URL: "https://example.com/form", Body: "a=1&c=2", Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}}
	require.ElementsMatch(t, []string{"a", "c"}, bodyParamNames(urlencoded))

	plainQuery := &navigation.Request{Method: "POST", URL: "https://example.com/form", Body: "a=1&c=2", Headers: map[string]string{"Content-Type": "text/plain"}}
	require.ElementsMatch(t, []string{"a", "c"}, bodyParamNames(plainQuery))
	plainLines := &navigation.Request{Method: "POST", URL: "https://example.com/form", Body: "a=1\r\nc=2\r\n", Headers: map[string]string{"Content-Type": "text/plain"}}
	require.ElementsMatch(t, []string{"a", "c"}, bodyParamNames(plainLines))

	noType := &navigation.Request{Method: "POST", URL: "https://example.com/form", Body: "a=1&c=2"}
	require.ElementsMatch(t, []string{"a", "c"}, bodyParamNames(noType))
}
