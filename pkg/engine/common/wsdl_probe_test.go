package common

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/katana/pkg/navigation"
)

// A seed written with dot segments still matches its own probe: the probe is
// built from the seed as it was written, and the parser resolves the link, so
// the two spellings of the path have to be compared as one.
func TestWsdlProbesKeepsTheProbeForASeedWithDotSegments(t *testing.T) {
	requests := []*navigation.Request{{URL: "https://example.com/b.asmx?wsdl", Method: http.MethodGet}}

	kept := WsdlProbes(requests, "https://example.com/a/../b.asmx")
	require.Len(t, kept, 1, "the probe for the seed's own path must survive the dot segments")
}
