package standard

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestStandardCrawl_EndpointFunctionTags(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<html><body>
				<a href="/signin">Sign In</a>
				<a href="/files/upload">Upload</a>
				<a href="/graphql">GraphQL</a>
				<a href="/api/v1/users/42">User</a>
				<a href="/blog/2026/12/25/welcome">Blog</a>
			</body></html>`)
		case "/signin":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<form method="post"><input name="u"><input type="password" name="p"></form>`)
		case "/files/upload":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<form method="post" enctype="multipart/form-data"><input type="file" name="f"></form>`)
		case "/graphql":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"data":{}}`)
		case "/api/v1/users/42":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"id":42}`)
		case "/blog/2026/12/25/welcome":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprint(w, `<html><body>Welcome post</body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var mu sync.Mutex
	gotTags := make(map[string][]string)

	opts := &types.Options{
		MaxDepth:     2,
		FieldScope:   "rdn",
		BodyReadSize: 1024 * 1024,
		Timeout:      10,
		Concurrency:  2,
		Parallelism:  2,
		RateLimit:    100,
		Strategy:     "breadth-first",
		Silent:       true,
		TagEndpoints: true,
		OnResult: func(r output.Result) {
			mu.Lock()
			defer mu.Unlock()
			gotTags[r.Request.URL] = append([]string(nil), r.Tags...)
		},
	}

	crawlerOpts, err := types.NewCrawlerOptions(opts)
	require.NoError(t, err)
	defer func() { _ = crawlerOpts.Close() }()

	crawler, err := New(crawlerOpts)
	require.NoError(t, err)
	defer func() { _ = crawler.Close() }()

	require.NoError(t, crawler.Crawl(srv.URL))

	require.Equal(t, []string{output.TagLogin}, gotTags[srv.URL+"/signin"])
	require.Equal(t, []string{output.TagUpload}, gotTags[srv.URL+"/files/upload"])
	require.Equal(t, []string{output.TagAPI, output.TagGraphQL}, gotTags[srv.URL+"/graphql"])
	require.Equal(t, []string{output.TagAPI, output.TagIDORCandidate}, gotTags[srv.URL+"/api/v1/users/42"])
	blogTags, ok := gotTags[srv.URL+"/blog/2026/12/25/welcome"]
	require.True(t, ok, "blog result was not delivered to OnResult")
	require.Empty(t, blogTags)
}

func TestStandardCrawl_EndpointFunctionTagsEffectiveHeaders(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	var mu sync.Mutex
	gotTags := make(map[string][]string)

	opts := &types.Options{
		MaxDepth:      1,
		FieldScope:    "rdn",
		BodyReadSize:  1024 * 1024,
		Timeout:       10,
		Concurrency:   1,
		Parallelism:   1,
		RateLimit:     100,
		Strategy:      "breadth-first",
		Silent:        true,
		TagEndpoints:  true,
		CustomHeaders: []string{"SOAPAction: GetUser"},
		OnResult: func(r output.Result) {
			mu.Lock()
			defer mu.Unlock()
			gotTags[r.Request.URL] = append([]string(nil), r.Tags...)
		},
	}

	crawlerOpts, err := types.NewCrawlerOptions(opts)
	require.NoError(t, err)
	defer func() { _ = crawlerOpts.Close() }()

	crawler, err := New(crawlerOpts)
	require.NoError(t, err)
	defer func() { _ = crawler.Close() }()

	target := srv.URL + "/service"
	require.NoError(t, crawler.Crawl(target))

	svcTags, ok := gotTags[target]
	require.True(t, ok, "service result was not delivered to OnResult")
	require.Equal(t, []string{output.TagAPI}, svcTags)
}
