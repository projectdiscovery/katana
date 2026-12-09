package blocker

import (
	"testing"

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
