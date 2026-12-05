package common

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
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
