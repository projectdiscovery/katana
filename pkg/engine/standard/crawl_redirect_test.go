package standard

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

// A form action is a relative reference, and a browser resolves it against
// the final URL of the page after redirects. Resolving against the requested
// URL reports the form on an endpoint it is not on.
func TestMakeRequestFormActionResolvesAgainstFinalURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a/old":
			http.Redirect(w, r, "/b/new/", http.StatusFound)
		case "/b/new/":
			_, _ = fmt.Fprint(w, `<html><body><form action="submit"><input name="q"></form></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	options, err := types.NewCrawlerOptions(&types.Options{
		MaxDepth:            1,
		FieldScope:          "rdn",
		BodyReadSize:        math.MaxInt,
		Timeout:             5,
		Retries:             0,
		Concurrency:         1,
		Strategy:            "breadth-first",
		Silent:              true,
		FormExtraction:      true,
		DisableUniqueFilter: true,
		OnResult:            func(output.Result) {},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = options.Close() })

	crawler, err := New(options)
	require.NoError(t, err)
	session, err := crawler.NewCrawlSessionWithURL(srv.URL + "/a/old")
	require.NoError(t, err)
	t.Cleanup(session.CancelFunc)

	resp, err := crawler.makeRequest(session, &navigation.Request{Method: http.MethodGet, URL: srv.URL + "/a/old"})
	require.NoError(t, err)
	require.Len(t, resp.Forms, 1)
	require.Equal(t, srv.URL+"/b/new/submit", resp.Forms[0].Action,
		"a relative form action resolves against the final URL after redirects")
}
