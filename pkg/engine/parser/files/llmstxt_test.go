package files

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

const llmsTxt = `# Example

> Example is a billing API.

## Docs

- [Quickstart](https://docs.example.com/quickstart.md): first steps
- [Webhooks](/docs/webhooks.md "Webhook events")
- [Errors](<docs/errors.md>)
- [Quickstart again](https://docs.example.com/quickstart.md)
- [Top](#docs)
- [Support](mailto:support@example.com)
- [Logo](data:image/svg+xml,%3Csvg/%3E)
- [Files](ftp://ftp.example.com/file)

## Optional

- [Changelog](/changelog)
`

func TestLLMsTxtLinks(t *testing.T) {
	require.Equal(t, []string{
		"https://docs.example.com/quickstart.md",
		"/docs/webhooks.md",
		"docs/errors.md",
		"/changelog",
	}, llmsTxtLinks(llmsTxt))
}

func TestLLMsTxtCrawlerVisit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/llms.txt" {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte(llmsTxt))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	crawler := &llmsTxtCrawler{httpclient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)}
	navigationRequests, err := crawler.Visit(context.Background(), server.URL+"/app/?a=1")
	require.NoError(t, err)
	var got []string
	for _, req := range navigationRequests {
		got = append(got, req.URL)
		require.Equal(t, "file", req.Tag)
		require.Equal(t, "llmstxt", req.Attribute)
	}
	require.Equal(t, []string{
		"https://docs.example.com/quickstart.md",
		server.URL + "/docs/webhooks.md",
		server.URL + "/docs/errors.md",
		server.URL + "/changelog",
	}, got)
}

func TestLLMsTxtCrawlerSkipsHTMLPages(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// a soft 404: the app shell for every path, with its own links
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(`<!doctype html><a href="/x">[x](/x)</a>`))
	}))
	defer server.Close()

	crawler := &llmsTxtCrawler{httpclient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)}
	navigationRequests, err := crawler.Visit(context.Background(), server.URL)
	require.NoError(t, err)
	require.Empty(t, navigationRequests)
}

func TestKnownFilesAllReadsLLMsTxt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/llms.txt" {
			_, _ = w.Write([]byte("- [Pricing](/pricing.md)\n"))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	for _, files := range []string{"all", "llmstxt"} {
		navigationRequests, _ := New(retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), files).RequestWithContext(context.Background(), server.URL)
		var got []string
		for _, req := range navigationRequests {
			got = append(got, req.URL)
		}
		require.Equal(t, []string{server.URL + "/pricing.md"}, got, files)
	}
}
