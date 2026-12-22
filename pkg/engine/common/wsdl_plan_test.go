package common

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/katana/pkg/engine/common/classify"
	"github.com/projectdiscovery/katana/pkg/navigation"
)

// serviceResponse builds a response for an unqueried .asmx URL, which is the
// shape the WSDL-only plan keys on.
func serviceResponse(t *testing.T, rawURL string, status int) *navigation.Response {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	require.NoError(t, err)
	return &navigation.Response{
		StatusCode: status,
		Resp:       &http.Response{Request: &http.Request{URL: parsed}},
	}
}

// TestPageParsePlanParsesAServicePageNothingClassified pins that a service page
// no verdict skipped keeps its own links. The probe is already among them,
// built by soapServiceParser on a 200, and a help page's ?op= operation links
// are links the site made: taking the WSDL-only plan here loses them on every
// crawl, including the default one where no classifier runs.
func TestPageParsePlanParsesAServicePageNothingClassified(t *testing.T) {
	shared := &Shared{}
	resp := serviceResponse(t, "https://shop.example/svc/Orders.asmx", http.StatusOK)

	skip, wsdlOnly := shared.PageParsePlan(nil, resp, classify.Verdict{Kind: classify.KindPage})
	require.False(t, skip, "a page nothing classified keeps its links")
	require.False(t, wsdlOnly)
}

// TestPageParsePlanAsksAClassifiedServiceForItsWsdl pins that a service page
// that is an error document still takes the WSDL-only plan: the probe is built
// from the URL, so it is the only request the response leaves behind.
func TestPageParsePlanAsksAClassifiedServiceForItsWsdl(t *testing.T) {
	shared := &Shared{}
	resp := serviceResponse(t, "https://shop.example/svc/Orders.asmx", http.StatusInternalServerError)

	skip, wsdlOnly := shared.PageParsePlan(nil, resp, classify.Verdict{Kind: classify.KindError})
	require.True(t, skip)
	require.True(t, wsdlOnly, "an error document's only request is the probe")
}

// TestWsdlProbesKeepsOnlyTheRequestedService pins that an error body's own link
// to another path or another host with ?wsdl does not survive the filter.
func TestWsdlProbesKeepsOnlyTheRequestedService(t *testing.T) {
	requests := []*navigation.Request{
		{URL: "https://shop.example/svc/Orders.asmx?wsdl"},
		{URL: "https://shop.example/svc/Other.asmx?wsdl"},
		{URL: "https://evil.example/svc/Orders.asmx?wsdl"},
		{URL: "https://shop.example/svc/Orders.asmx"},
	}

	kept := wsdlProbes(requests, "https://shop.example/svc/Orders.asmx")
	require.Len(t, kept, 1)
	require.Equal(t, "https://shop.example/svc/Orders.asmx?wsdl", kept[0].URL)
}
