package runner

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// -mrs 0 reads no body at all, which is the documented behaviour of a limit
// reader of zero bytes and what the browser engines are held to as well. The
// value is kept, and the run is warned instead.
func TestValidateOptionsKeepsANonPositiveBodyReadSize(t *testing.T) {
	for name, size := range map[string]int{"zero": 0, "negative": -1} {
		t.Run(name, func(t *testing.T) {
			options := &types.Options{
				MaxDepth:     1,
				URLs:         []string{"https://example.com"},
				BodyReadSize: size,
				Timeout:      5,
			}
			require.NoError(t, validateOptions(options))
			require.Equal(t, size, options.BodyReadSize, "the flag keeps the meaning it is tested for elsewhere")
		})
	}
}
