package crawler

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func TestHostOfAction(t *testing.T) {
	require.Equal(t, "example.com", hostOfAction(&types.Action{
		Type:  types.ActionTypeLoadURL,
		Input: "https://example.com/a?b=1",
	}))
	require.Equal(t, "sub.example.com", hostOfAction(&types.Action{
		Type:  types.ActionTypeLoadURL,
		Input: "//sub.example.com/path",
	}))
	// The crawl loop only asks for a host on a navigation action, so a click
	// never reaches the host rate limiter.
	require.Equal(t, "", hostOfAction(&types.Action{Type: types.ActionTypeLeftClick}))
	require.Equal(t, "", hostOfAction(nil))
}
