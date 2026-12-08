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

func TestBodyMediaSourceParsers(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/html/body/xyz/")

	tests := []struct {
		name   string
		parser ResponseParserFunc
		html   string
		want   []string
	}{
		{
			name:   "video source src",
			parser: bodyVideoTagParser,
			html:   `<video controls><source src="/media/clip" type="video/mp4"></video>`,
			want:   []string{"https://security-crawl-maze.app/media/clip"},
		},
		{
			name:   "video source srcset",
			parser: bodyVideoTagParser,
			html:   `<video><source srcset="/media/a 1x, /media/b 2x"></video>`,
			want:   []string{"https://security-crawl-maze.app/media/a", "https://security-crawl-maze.app/media/b"},
		},
		{
			name:   "picture source srcset",
			parser: bodyPictureTagParser,
			html:   `<picture><source srcset="/img/a 1x, /img/b 2x" type="image/avif"><img src="/img/c"></picture>`,
			want:   []string{"https://security-crawl-maze.app/img/a", "https://security-crawl-maze.app/img/b"},
		},
		{
			name:   "source outside picture and video is ignored",
			parser: bodyPictureTagParser,
			html:   `<div><source src="/nope"></div>`,
			want:   nil,
		},
		{
			name:   "audio track",
			parser: bodyAudioTagParser,
			html:   `<audio controls><track src="/media/captions"></audio>`,
			want:   []string{"https://security-crawl-maze.app/media/captions"},
		},
		{
			name:   "link imagesrcset",
			parser: bodyLinkHrefTagParser,
			html:   `<link rel="preload" as="image" imagesrcset="/img/a 1x, /img/b 2x" href="/img/c">`,
			want:   []string{"https://security-crawl-maze.app/img/c", "https://security-crawl-maze.app/img/a", "https://security-crawl-maze.app/img/b"},
		},
		{
			name:   "link imagesrcset without href",
			parser: bodyLinkHrefTagParser,
			html:   `<link rel="preload" as="image" imagesrcset="/img/a 1x">`,
			want:   []string{"https://security-crawl-maze.app/img/a"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(tc.html))
			require.NoError(t, err)
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: doc}
			var got []string
			for _, r := range tc.parser(resp) {
				got = append(got, r.URL)
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestMediaSourceParsersRegistered(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/")
	doc, _ := goquery.NewDocumentFromReader(strings.NewReader(`<picture><source srcset="/img/a"></picture><video><source src="/media/v"></video>`))
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: doc}
	var got []string
	for _, p := range *NewResponseParser() {
		if p.parserType == bodyParser {
			for _, r := range p.parserFunc(resp) {
				got = append(got, r.URL)
			}
		}
	}
	require.ElementsMatch(t, []string{"https://security-crawl-maze.app/img/a", "https://security-crawl-maze.app/media/v"}, got)
}
