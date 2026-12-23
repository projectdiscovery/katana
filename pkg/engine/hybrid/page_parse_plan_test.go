package hybrid

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/katana/pkg/navigation"
)

// A classified service answer leaves the crawl only its ?wsdl probe: the probe
// is built from the URL, and the links an error template carries are not the
// site's. A page no verdict skipped keeps every link it parsed.
func TestKeepPageRequestsLeavesOnlyTheServiceProbe(t *testing.T) {
	requests := []*navigation.Request{
		{URL: "https://shop.example/error?next=/admin", Tag: "a", Attribute: "href"},
		{URL: "https://shop.example/svc/Orders.asmx?wsdl", Tag: "wsdl", Attribute: "service"},
	}

	kept := keepPageRequests(requests, nil, "https://shop.example/svc/Orders.asmx", true)
	require.Len(t, kept, 1, "only the probe survives a WSDL-only plan")
	require.Equal(t, "https://shop.example/svc/Orders.asmx?wsdl", kept[0].URL)

	require.Equal(t, requests, keepPageRequests(requests, nil, "https://shop.example/svc/Orders.asmx", false),
		"a page nothing skipped keeps every link it parsed")
}
