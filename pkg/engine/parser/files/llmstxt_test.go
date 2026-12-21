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

func TestLLMsTxtLinksForms(t *testing.T) {
	for body, want := range map[string][]string{
		"[Page](/wiki/Foo_(bar))":                            {"/wiki/Foo_(bar)"},
		"[GET /users/[id]](/docs/users.md)":                  {"/docs/users.md"},
		"[GET /users/[id]/posts](/docs/posts.md)":            {"/docs/posts.md"},
		"[Docs](/docs.md 'Docs')":                            {"/docs.md"},
		"[Docs](/docs.md (Docs))":                            {"/docs.md"},
		"[Docs][d]\n\n[d]: /docs.md\n":                       {"/docs.md"},
		"[Docs]\r\n\r\n[Docs]: </docs.md> 'Docs'\r\n":        {"/docs.md"},
		"[![Docs](badge.svg)](https://docs.example.com)":     {"https://docs.example.com"},
		"[![Docs](badge_(1).svg)](https://docs.example.com)": {"https://docs.example.com"},
		"[see [Docs](/docs.md)](/other.md)":                  {"/docs.md"},
		"- API\n    - [a](/a.md)\n\n    - [b](/b.md)":        {"/a.md", "/b.md"},
		"[^1]: https://example.com/footnote\n":               nil,
		"[Note]: /broken( \"See [Docs](/docs.md)\"\n":        {"/docs.md"},
		"[Note]: </broken \"See [Docs](/docs.md)\"\n":        {"/docs.md"},
		"[Docs]: /wiki/Foo_(bar)\n":                          {"/wiki/Foo_(bar)"},
		"[Note]: ([Docs][d])\n":                              nil,
		"[Note]: this is not a definition\n":                 nil,
	} {
		require.Equal(t, want, llmsTxtLinks(body), body)
	}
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

func TestLLMsTxtCrawlerTruncatedFile(t *testing.T) {
	body := "[Pricing](/pricing.md) and [plans][p]\n\n[p]: /plans.md"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()

	for maxBodySize, want := range map[int][]string{
		// cut after a complete link, which is kept
		len("[Pricing](/pricing.md) and"): {server.URL + "/pricing.md"},
		// cut inside the definition, which would otherwise read as /pla
		len(body) - 5: {server.URL + "/pricing.md"},
		// a file exactly at the cap is complete
		len(body): {server.URL + "/pricing.md", server.URL + "/plans.md"},
	} {
		crawler := &llmsTxtCrawler{httpclient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), maxBodySize: maxBodySize}
		navigationRequests, err := crawler.Visit(context.Background(), server.URL)
		require.NoError(t, err)
		var got []string
		for _, req := range navigationRequests {
			got = append(got, req.URL)
		}
		require.Equal(t, want, got)
	}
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
