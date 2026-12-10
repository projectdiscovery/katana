// Package blocker stops a headless browser from downloading resource types a
// crawl has no use for, such as images, media and fonts.
package blocker

import (
	"fmt"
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

// Fail aborts a paused request as blocked by the client.
func Fail(page *rod.Page, e *proto.FetchRequestPaused) error {
	return proto.FetchFailRequest{
		RequestID:   e.RequestID,
		ErrorReason: proto.NetworkErrorReasonBlockedByClient,
	}.Call(page)
}
