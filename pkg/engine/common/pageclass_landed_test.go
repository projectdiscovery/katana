package common

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/katana/pkg/engine/common/classify"
	"github.com/projectdiscovery/katana/pkg/navigation"
)

// TestPageVerdictReadsTheLandedDocumentsStatus pins that the classifier reads
// the status of the document the browser landed on, not the redirect's: a URL
// that redirects to a 404 is an error document even though the response the
// crawl reports is the 302.
func TestPageVerdictReadsTheLandedDocumentsStatus(t *testing.T) {
	shared := &Shared{pageClassifier: classify.New(classify.Options{})}
	resp := &navigation.Response{
		StatusCode:     http.StatusFound,
		DocumentStatus: http.StatusNotFound,
		Body:           `<html><body><p>Nothing here.</p></body></html>`,
	}
	verdict := shared.PageVerdict(&navigation.Request{URL: "https://example.com/old"}, resp)
	require.Equal(t, classify.KindError, verdict.Kind)
	require.True(t, verdict.SkipParse())
}
