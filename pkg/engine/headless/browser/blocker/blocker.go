// Package blocker stops a headless browser from downloading resource types a
// crawl has no use for, such as images, media and fonts, and from navigating
// to URLs outside the crawl scope.
package blocker

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/proto"
)

var resourceTypes = map[string]proto.NetworkResourceType{
	"image": proto.NetworkResourceTypeImage,
	"media": proto.NetworkResourceTypeMedia,
	"font":  proto.NetworkResourceTypeFont,
}

// ResourceTypes returns the browser resource types for -block-resources values.
func ResourceTypes(names []string) ([]proto.NetworkResourceType, error) {
	var types []proto.NetworkResourceType
	for _, name := range names {
		resourceType, ok := resourceTypes[strings.ToLower(strings.TrimSpace(name))]
		if !ok {
			return nil, fmt.Errorf("invalid resource type %q to block, expected image, media or font", name)
		}
		if !slices.Contains(types, resourceType) {
			types = append(types, resourceType)
		}
	}
	return types, nil
}

// Patterns returns fetch patterns that pause requests of the given types
// before they are sent. Only these types are paused, so other requests do not
// pay for an extra round trip.
func Patterns(types []proto.NetworkResourceType) []*proto.FetchRequestPattern {
	patterns := make([]*proto.FetchRequestPattern, 0, len(types))
	for _, resourceType := range types {
		patterns = append(patterns, &proto.FetchRequestPattern{
			URLPattern:   "*",
			ResourceType: resourceType,
			RequestStage: proto.FetchRequestStageRequest,
		})
	}
	return patterns
}

// NavigationPattern pauses document requests before they are sent, so where
// the page navigates, through a link, a script or a redirect, can be checked
// against the crawl scope.
func NavigationPattern() *proto.FetchRequestPattern {
	return &proto.FetchRequestPattern{
		URLPattern:   "*",
		ResourceType: proto.NetworkResourceTypeDocument,
		RequestStage: proto.FetchRequestStageRequest,
	}
}

// IsOutOfScopeNavigation reports whether a paused request-stage event is the
// page's main frame leaving the crawl scope. Frames and subresources are left
// alone, the page needs them to render. The seed is always allowed, so a crawl
// starts even when no in-scope pattern admits it.
func IsOutOfScopeNavigation(page *rod.Page, e *proto.FetchRequestPaused, seed string, inScope func(string) bool) bool {
	if e.ResourceType != proto.NetworkResourceTypeDocument || e.FrameID != page.FrameID || inScope == nil {
		return false
	}
	return !inScope(e.Request.URL) && !sameURL(seed, e.Request.URL)
}

// sameURL compares two URLs without their fragment, which a request never
// carries, and with an empty path read as "/".
func sameURL(a, b string) bool {
	normalize := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return raw
		}
		u.Fragment = ""
		if u.Path == "" {
			u.Path = "/"
		}
		return u.String()
	}
	return normalize(a) == normalize(b)
}

// Fail aborts a paused request as blocked by the client.
func Fail(page *rod.Page, e *proto.FetchRequestPaused) error {
	return proto.FetchFailRequest{
		RequestID:   e.RequestID,
		ErrorReason: proto.NetworkErrorReasonBlockedByClient,
	}.Call(page)
}
