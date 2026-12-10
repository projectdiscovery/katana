package parser

import (
	"net/http"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// imageReferenceRequests returns the URLs the parser discovers in body, a
// fragment served from the site root.
func imageReferenceRequests(t *testing.T, body string) []string {
	t.Helper()
	parsed, err := urlutil.Parse("https://security-crawl-maze.app/")
	require.NoError(t, err)
	documentReader, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(t, err)
	resp := &navigation.Response{
		Resp:       &http.Response{Request: &http.Request{URL: parsed.URL}},
		Reader:     documentReader,
		StatusCode: http.StatusOK,
	}
	requests := NewResponseParser().ParseResponse(resp)
	urls := make([]string, 0, len(requests))
	for _, request := range requests {
		urls = append(urls, request.URL)
	}
	return urls
}

func TestSrcSetSpaceBeforeComma(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "img srcset",
			body: `<img srcset="/img/1x.png 1x , /img/2x.png 2x">`,
			want: []string{
				"https://security-crawl-maze.app/img/1x.png",
				"https://security-crawl-maze.app/img/2x.png",
			},
		},
		{
			name: "img srcset with width descriptors",
			body: `<img srcset="/img/small.png 480w , /img/large.png 800w">`,
			want: []string{
				"https://security-crawl-maze.app/img/small.png",
				"https://security-crawl-maze.app/img/large.png",
			},
		},
		{
			name: "source srcset",
			body: `<picture><source srcset="/source/1x.webp 1x , /source/2x.webp 2x"></picture>`,
			want: []string{
				"https://security-crawl-maze.app/source/1x.webp",
				"https://security-crawl-maze.app/source/2x.webp",
			},
		},
		{
			name: "link imagesrcset",
			body: `<link rel="preload" as="image" imagesrcset="/preload/1x.png 1x , /preload/2x.png 2x">`,
			want: []string{
				"https://security-crawl-maze.app/preload/1x.png",
				"https://security-crawl-maze.app/preload/2x.png",
			},
		},
		{
			name: "lazy data-srcset",
			body: `<img data-srcset="/lazy/1x.png 1x , /lazy/2x.png 2x">`,
			want: []string{
				"https://security-crawl-maze.app/lazy/1x.png",
				"https://security-crawl-maze.app/lazy/2x.png",
			},
		},
		{
			name: "input type image srcset",
			body: `<input type="image" srcset="/button/1x.png 1x, /button/2x.png 2x">`,
			want: []string{
				"https://security-crawl-maze.app/button/1x.png",
				"https://security-crawl-maze.app/button/2x.png",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, imageReferenceRequests(t, test.body))
		})
	}
}

func TestCSSImageSetReferences(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "style element",
			body: `<style>.hero{background-image:image-set("/set/1x.png" 1x, "/set/2x.png" 2x)}</style>`,
			want: []string{
				"https://security-crawl-maze.app/set/1x.png",
				"https://security-crawl-maze.app/set/2x.png",
			},
		},
		{
			name: "style attribute",
			body: `<div style="background-image:image-set('/attr/1x.png' 1x, '/attr/2x.png' 2x)"></div>`,
			want: []string{
				"https://security-crawl-maze.app/attr/1x.png",
				"https://security-crawl-maze.app/attr/2x.png",
			},
		},
		{
			name: "webkit prefix",
			body: `<style>.hero{background:-webkit-image-set("/webkit/1x.png" 1x, "/webkit/2x.png" 2x)}</style>`,
			want: []string{
				"https://security-crawl-maze.app/webkit/1x.png",
				"https://security-crawl-maze.app/webkit/2x.png",
			},
		},
		{
			name: "type descriptor",
			body: `<style>.hero{background-image:image-set("/type/a.avif" type("image/avif"), "/type/b.png" type("image/png"))}</style>`,
			want: []string{
				"https://security-crawl-maze.app/type/a.avif",
				"https://security-crawl-maze.app/type/b.png",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, imageReferenceRequests(t, test.body))
		})
	}
}

func TestAppletArchiveList(t *testing.T) {
	body := `<applet archive="/jar/one.jar /jar/two.jar" codebase="/jar/"></applet>`
	require.Equal(t, []string{
		"https://security-crawl-maze.app/jar/one.jar",
		"https://security-crawl-maze.app/jar/two.jar",
		"https://security-crawl-maze.app/jar/",
	}, imageReferenceRequests(t, body))
}
