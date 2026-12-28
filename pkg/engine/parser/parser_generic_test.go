//go:build !(386 || windows)

package parser

import (
	"net/http"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

func TestScriptJSFileJsluiceParser(t *testing.T) {
	newResponse := func(t *testing.T, rawURL, contentType, body string) *navigation.Response {
		t.Helper()
		parsed, err := urlutil.Parse(rawURL)
		require.NoError(t, err)
		header := http.Header{}
		if contentType != "" {
			header.Set("Content-Type", contentType)
		}
		return &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: header}, Body: body}
	}
	const jsBody = `fetch("/api/v1/users");`
	const cssBody = `.b{content:"/api/v1/not-an-endpoint"}`

	tests := []struct {
		name, url, contentType, body string
		wantParsed                   bool
	}{
		{"js extension", "https://example.com/app.js", "", jsBody, true},
		{"uppercase js extension", "https://example.com/app.JS", "", jsBody, true},
		{"javascript content type", "https://example.com/bundle", "application/javascript", jsBody, true},
		{"javascript content type with charset", "https://example.com/bundle", "Application/JavaScript; charset=utf-8", jsBody, true},
		{"text ecmascript content type", "https://example.com/bundle", "text/ecmascript", jsBody, true},
		{"application ecmascript content type", "https://example.com/bundle", "application/ecmascript", jsBody, true},
		{"x-javascript content type", "https://example.com/bundle", "application/x-javascript", jsBody, true},
		{"versioned javascript content type", "https://example.com/bundle", "text/javascript1.5", jsBody, true},
		{"css extension with css content type", "https://example.com/styles.css", "text/css", cssBody, false},
		{"css extension with javascript content type", "https://example.com/styles.css", "application/javascript", cssBody, false},
		{"uppercase css extension with javascript content type", "https://example.com/styles.CSS", "application/javascript", cssBody, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := scriptJSFileJsluiceParser(newResponse(t, tt.url, tt.contentType, tt.body))
			require.Equal(t, tt.wantParsed, len(got) > 0, "unexpected jsluice result: %v", got)
		})
	}
}

func TestScriptJSFileJsluiceParserSkipsNextBuildManifest(t *testing.T) {
	parsed, err := urlutil.Parse("https://example.com/_next/static/b1d/_buildManifest.js")
	require.NoError(t, err)
	body := `self.__BUILD_MANIFEST={"/":["static/chunks/pages/index-1.js"],"/post/[id]":["static/chunks/pages/post-2.js"]};`
	resp := &navigation.Response{
		Resp: &http.Response{
			Request: &http.Request{URL: parsed.URL},
			Header:  http.Header{"Content-Type": []string{"application/javascript"}},
		},
		Body: body,
	}
	require.Empty(t, scriptJSFileJsluiceParser(resp))
}

func TestInitWithOptionsJsluiceParsesNextBuildManifest(t *testing.T) {
	parsed, err := urlutil.Parse("https://example.com/_next/static/b1d/_buildManifest.js")
	require.NoError(t, err)
	resp := &navigation.Response{
		Resp: &http.Response{
			Request: &http.Request{URL: parsed.URL},
			Header:  http.Header{"Content-Type": []string{"application/javascript"}},
		},
		Body:         `self.__BUILD_MANIFEST={"/":["static/chunks/pages/index-1.js"],"/admin":["static/chunks/pages/admin-2.js"]};`,
		RootHostname: "example.com",
	}

	p := NewResponseParser()
	p.InitWithOptions(&Options{ScrapeJSLuiceResponses: true})
	var got []string
	for _, r := range p.ParseResponse(resp) {
		got = append(got, r.URL)
	}
	require.Contains(t, got, "https://example.com/admin")
	require.Contains(t, got, "https://example.com/_next/static/chunks/pages/admin-2.js")
	require.NotContains(t, got, "https://example.com/_next/static/b1d/static/chunks/pages/admin-2.js")

	// enabling both flags registers the manifest parser once
	both := NewResponseParser()
	both.InitWithOptions(&Options{ScrapeJSResponses: true, ScrapeJSLuiceResponses: true})
	adminCount := 0
	for _, r := range both.ParseResponse(resp) {
		if r.URL == "https://example.com/admin" {
			adminCount++
		}
	}
	require.Equal(t, 1, adminCount)
}

// An engine that loads each request as a page sends no body, so a GraphQL
// operation would go out as a GET without its query.
func TestNavigationOnlyLeavesOutGraphQLOperations(t *testing.T) {
	const bundle = `a.uri="/api/graphql";q("query viewer { me { id } }")`
	posts := func(options *Options) int {
		p := NewResponseParser()
		p.InitWithOptions(options)
		parsed, err := urlutil.Parse("https://app.example/assets/main.js")
		require.NoError(t, err)
		count := 0
		for _, req := range p.ParseResponse(&navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{}}, Body: bundle}) {
			if req.Tag == "graphql" {
				count++
			}
		}
		return count
	}
	require.Equal(t, 1, posts(&Options{ScrapeJSResponses: true}))
	require.Zero(t, posts(&Options{ScrapeJSResponses: true, NavigationOnly: true}))
}
