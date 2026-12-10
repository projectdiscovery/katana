package blocker

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/stretchr/testify/require"
)

func TestResourceTypes(t *testing.T) {
	types, err := ResourceTypes([]string{"image", " Font ", "image"})
	require.NoError(t, err)
	require.Equal(t, []proto.NetworkResourceType{proto.NetworkResourceTypeImage, proto.NetworkResourceTypeFont}, types)

	types, err = ResourceTypes(nil)
	require.NoError(t, err)
	require.Empty(t, types)

	_, err = ResourceTypes([]string{"stylesheet"})
	require.Error(t, err)
}

func TestPatterns(t *testing.T) {
	patterns := Patterns([]proto.NetworkResourceType{proto.NetworkResourceTypeMedia})
	require.Equal(t, []*proto.FetchRequestPattern{{
		URLPattern:   "*",
		ResourceType: proto.NetworkResourceTypeMedia,
		RequestStage: proto.FetchRequestStageRequest,
	}}, patterns)
	require.Empty(t, Patterns(nil))
}

func TestIsOutOfScopeNavigation(t *testing.T) {
	page := &rod.Page{FrameID: "main"}
	seed := "http://127.0.0.1:8080"
	inScope := func(u string) bool { return strings.HasPrefix(u, "http://127.0.0.1:8080/app/") }
	paused := func(resourceType proto.NetworkResourceType, frame proto.PageFrameID, url string) *proto.FetchRequestPaused {
		return &proto.FetchRequestPaused{ResourceType: resourceType, FrameID: frame, Request: &proto.NetworkRequest{URL: url}}
	}
	document := proto.NetworkResourceTypeDocument

	require.True(t, IsOutOfScopeNavigation(page, paused(document, "main", "http://127.0.0.1:9999/"), seed, inScope), "main frame leaving the scope")
	require.False(t, IsOutOfScopeNavigation(page, paused(document, "main", "http://127.0.0.1:8080/app/x"), seed, inScope), "in scope")
	require.False(t, IsOutOfScopeNavigation(page, paused(document, "main", "http://127.0.0.1:8080/"), seed, inScope), "the seed is always allowed")
	require.False(t, IsOutOfScopeNavigation(page, paused(document, "frame-2", "http://127.0.0.1:9999/"), seed, inScope), "iframes are left alone")
	require.False(t, IsOutOfScopeNavigation(page, paused(proto.NetworkResourceTypeScript, "main", "http://127.0.0.1:9999/a.js"), seed, inScope), "subresources are left alone")
	require.False(t, IsOutOfScopeNavigation(page, paused(document, "main", "http://127.0.0.1:9999/"), seed, nil), "no scope validator")
}
