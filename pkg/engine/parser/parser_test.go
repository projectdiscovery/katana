package parser

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/decider"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/projectdiscovery/katana/pkg/utils"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

func TestHeaderParsers(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/headers/xyz/")

	t.Run("content-location", func(t *testing.T) {
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{"Content-Location": []string{"/test/headers/content-location.found"}}}}
		navigationRequests := headerContentLocationParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/headers/content-location.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("link", func(t *testing.T) {
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{"Link": []string{"</test/headers/link.found>; rel=\"preload\""}}}}
		navigationRequests := headerLinkParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/headers/link.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("link-multiple-fields-and-comma", func(t *testing.T) {
		header := http.Header{}
		header.Add("Link", "</one?a=1,2>; rel=\"next\"")
		header.Add("Link", "</two>; rel=\"prev\", </three>; rel=\"last\"")
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: header}}
		navigationRequests := headerLinkParser(resp)
		var got []string
		for _, r := range navigationRequests {
			got = append(got, r.URL)
		}
		require.Equal(t, []string{
			"https://security-crawl-maze.app/one?a=1,2",
			"https://security-crawl-maze.app/two",
			"https://security-crawl-maze.app/three",
		}, got)
	})
	t.Run("location", func(t *testing.T) {
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{"Location": []string{"http://security-crawl-maze.app/test/headers/location.found"}}}}
		navigationRequests := headerLocationParser(resp)
		require.Equal(t, "http://security-crawl-maze.app/test/headers/location.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("refresh", func(t *testing.T) {
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{"Refresh": []string{"999; url=/test/headers/refresh.found"}}}}
		navigationRequests := headerRefreshParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/headers/refresh.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("reporting", func(t *testing.T) {
		header := http.Header{}
		header.Add("Content-Security-Policy", "default-src 'self'; report-uri /test/headers/csp.found; report-to grp")
		header.Add("Content-Security-Policy-Report-Only", "script-src 'none'; report-uri https://reports.example/csp-ro")
		header.Add("Report-To", `{"group":"grp","max_age":10,"endpoints":[{"url":"/test/headers/report-to.found"}]}`)
		header.Add("Reporting-Endpoints", `main="/test/headers/reporting-endpoints.found"`)
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: header}}
		var got []string
		for _, r := range headerReportingParser(resp) {
			got = append(got, r.Attribute+" "+r.URL)
		}
		require.Equal(t, []string{
			"content-security-policy https://security-crawl-maze.app/test/headers/csp.found",
			"content-security-policy-report-only https://reports.example/csp-ro",
			"report-to https://security-crawl-maze.app/test/headers/report-to.found",
			"reporting-endpoints https://security-crawl-maze.app/test/headers/reporting-endpoints.found",
		}, got)
	})
}

func TestBodyParsers(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/html/body/xyz/")

	t.Run("a", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<a href=/test/html/body/a/href.found>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyATagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/a/href.found", navigationRequests[0].URL, "could not get correct url")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader("<a ping=/test/html/body/a/ping.found>"))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyATagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/a/ping.found", navigationRequests[0].URL, "could not get correct url")

		// ping holds a space-separated set of URLs: each one is discovered
		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<a ping="/test/html/body/a/ping1.found /test/html/body/a/ping2.found">`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyATagParser(resp)
		var pings []string
		for _, req := range navigationRequests {
			pings = append(pings, req.URL)
		}
		require.Equal(t, []string{
			"https://security-crawl-maze.app/test/html/body/a/ping1.found",
			"https://security-crawl-maze.app/test/html/body/a/ping2.found",
		}, pings, "every URL in a ping attribute should be crawled")
	})
	t.Run("background", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<body background=\"/test/html/body/background.found\"></body>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyBackgroundTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/background.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("blockquote", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<blockquote cite="/test/html/body/blockquote/cite.found"></blockquote>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyBlockquoteCiteTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/blockquote/cite.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("area", func(t *testing.T) {
		t.Run("ping", func(t *testing.T) {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<map name="map">
		<area ping="/test/html/body/map/area/ping.found" shape="rect" coords="0,0,150,150" href="#">
	  </map>`))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			// This area carries href="#" as well, so assert on the set rather
			// than on a position.
			var got []string
			for _, req := range bodyMapAreaTagParser(resp) {
				got = append(got, req.URL)
			}
			require.Contains(t, got, "https://security-crawl-maze.app/test/html/body/map/area/ping.found", "could not get correct url")
		})
		t.Run("ping-multiple", func(t *testing.T) {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<map name="map">
		<area ping="/test/html/body/map/area/ping1.found /test/html/body/map/area/ping2.found" shape="rect" coords="0,0,150,150">
	  </map>`))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			var got []string
			for _, req := range bodyMapAreaTagParser(resp) {
				got = append(got, req.URL)
			}
			require.Equal(t, []string{
				"https://security-crawl-maze.app/test/html/body/map/area/ping1.found",
				"https://security-crawl-maze.app/test/html/body/map/area/ping2.found",
			}, got, "every URL in a ping attribute should be crawled")
		})
		t.Run("href", func(t *testing.T) {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<map name="map">
		<area shape="rect" coords="0,0,150,150" href="/test/html/body/map/area/href.found">
	  </map>`))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			navigationRequests := bodyMapAreaTagParser(resp)
			require.Len(t, navigationRequests, 1, "an area href should be crawled like any other link")
			require.Equal(t, "https://security-crawl-maze.app/test/html/body/map/area/href.found", navigationRequests[0].URL, "could not get correct url")
		})
	})
	t.Run("audio", func(t *testing.T) {
		t.Run("src", func(t *testing.T) {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<audio src=\"/test/html/body/audio/src.found\"></audio>"))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			navigationRequests := bodyAudioTagParser(resp)
			require.Equal(t, "https://security-crawl-maze.app/test/html/body/audio/src.found", navigationRequests[0].URL, "could not get correct url")
		})
		t.Run("source", func(t *testing.T) {
			t.Run("src", func(t *testing.T) {
				documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<audio controls><source src=\"/test/html/body/audio/source/src.found\" type=\"audio/mpeg\"></audio>"))
				resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
				navigationRequests := bodyAudioTagParser(resp)
				require.Equal(t, "https://security-crawl-maze.app/test/html/body/audio/source/src.found", navigationRequests[0].URL, "could not get correct url")
			})
			t.Run("srcset", func(t *testing.T) {
				var gotURL []string
				documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<audio controls>
				<source srcset="/test/html/body/audio/source/srcset1x.found 1x,
								/test/html/body/audio/source/srcset2x.found 2x">
			</audio>`))
				resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
				for _, navigationRequest := range bodyAudioTagParser(resp) {
					gotURL = append(gotURL, navigationRequest.URL)
				}
				require.ElementsMatch(t, []string{
					"https://security-crawl-maze.app/test/html/body/audio/source/srcset1x.found",
					"https://security-crawl-maze.app/test/html/body/audio/source/srcset2x.found",
				}, gotURL, "could not get correct url")
			})
		})
	})
	t.Run("img", func(t *testing.T) {
		t.Run("dynsrc", func(t *testing.T) {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<img dynsrc="/test/html/body/img/dynsrc.found">`))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			navigationRequests := bodyImgTagParser(resp)
			require.Equal(t, "https://security-crawl-maze.app/test/html/body/img/dynsrc.found", navigationRequests[0].URL, "could not get correct url")
		})
		t.Run("longdesc", func(t *testing.T) {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<img alt="" src="#" longdesc="/test/html/body/img/longdesc.found">`))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			navigationRequests := bodyImgTagParser(resp)
			require.Equal(t, "https://security-crawl-maze.app/test/html/body/img/longdesc.found", navigationRequests[0].URL, "could not get correct url")
		})
		t.Run("lowsrc", func(t *testing.T) {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<img lowsrc="/test/html/body/img/lowsrc.found">`))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			navigationRequests := bodyImgTagParser(resp)
			require.Equal(t, "https://security-crawl-maze.app/test/html/body/img/lowsrc.found", navigationRequests[0].URL, "could not get correct url")
		})
		t.Run("src", func(t *testing.T) {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<img src="/test/html/body/img/src.found">`))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			navigationRequests := bodyImgTagParser(resp)
			require.Equal(t, "https://security-crawl-maze.app/test/html/body/img/src.found", navigationRequests[0].URL, "could not get correct url")
		})
		t.Run("srcset", func(t *testing.T) {
			var gotURL []string
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<img srcset="/test/html/body/img/srcset1x.found 1x,
				/test/html/body/img/srcset2x.found 2x">`))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			for _, navigationResponse := range bodyImgTagParser(resp) {
				gotURL = append(gotURL, navigationResponse.URL)
			}
			require.ElementsMatch(t, []string{
				"https://security-crawl-maze.app/test/html/body/img/srcset1x.found",
				"https://security-crawl-maze.app/test/html/body/img/srcset2x.found",
			}, gotURL, "could not get correct url")
		})
		t.Run("srcset-with-data-src", func(t *testing.T) {
			var gotURL []string
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<img src="data:image/gif;base64,R0lGODlhAQABAAAAACw="
				srcset="/test/html/body/img/srcset1x.found 1x, /test/html/body/img/srcset2x.found 2x">`))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			for _, navigationResponse := range bodyImgTagParser(resp) {
				gotURL = append(gotURL, navigationResponse.URL)
			}
			require.ElementsMatch(t, []string{
				"https://security-crawl-maze.app/test/html/body/img/srcset1x.found",
				"https://security-crawl-maze.app/test/html/body/img/srcset2x.found",
			}, gotURL, "could not get correct url")
		})
	})
	t.Run("html-body", func(t *testing.T) {
		// TODO: Fix parsing
		//
		// parsed, _ = url.Parse("https://security-crawl-maze.app/html/body/frameset/frame/src.html")
		// var gotURL []string
		// resp := navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Body: []byte(`<p>
		// 	The test contains an inline string with known extension - /string-known-extension.pdf
		// 	The test contains an inline string - ./test/html/misc/string/dot-slash-prefix.found
		// 	The test contains an inline string - ../test/html/misc/string/dot-dot-slash-prefix.found
		// 	The test contains an inline string - http://security-crawl-maze.app/test/html/misc/string/url-string.found
		//   </p>`), Options: &types.CrawlerOptions{Options: &types.Options{ScrapeJSResponses: true}}}
		// bodyScrapeEndpointsParser(resp, func(resp navigation.Request) {
		// 	gotURL = append(gotURL, resp.URL)
		// })
		// require.ElementsMatch(t, []string{
		// 	"https://security-crawl-maze.app/test/string-known-extension.pdf",
		// 	"https://security-crawl-maze.app/test/html/misc/string/dot-slash-prefix.found",
		// 	"https://security-crawl-maze.app/test/html/misc/string/dot-dot-slash-prefix.found",
		// 	"http://security-crawl-maze.app/test/html/misc/string/url-string.found",
		// }, gotURL, "could not get correct url")
	})
	t.Run("object", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<object data="/test/html/body/object/data.found"></object>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyObjectTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/object/data.found", navigationRequests[0].URL, "could not get correct url")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<object codebase="/test/html/body/object/codebase.found"></object>`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyObjectTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/object/codebase.found", navigationRequests[0].URL, "could not get correct url")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<object classid="clsid:6BF52A52-394A-11d3-B153-00C04F79FAA6">
		<param name="ref" value="/test/html/body/object/param/value.found"></param>
	  </object>`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyObjectTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/object/param/value.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("svg", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">
		<image xlink:href="/test/html/body/svg/image/xlink.found"/>
	  </svg>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodySvgTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/svg/image/xlink.found", navigationRequests[0].URL, "could not get correct url")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">
		<script xlink:href="/test/html/body/svg/script/xlink.found"></script>
	  </svg>`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodySvgTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/svg/script/xlink.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("table", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<table background="/test/html/body/table/background.found"></table>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyTableTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/table/background.found", navigationRequests[0].URL, "could not get correct url")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<table>
		<tr>
			<td background="/test/html/body/table/td/background.found"></td>
		</tr>
	</table>`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyTableTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/table/td/background.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("video", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<video poster="/test/html/body/video/poster.found"></video>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyVideoTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/video/poster.found", navigationRequests[0].URL, "could not get correct url")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<video src="/test/html/body/video/src.found"></video>`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyVideoTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/video/src.found", navigationRequests[0].URL, "could not get correct url")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<video width="320" height="240" controls>
		<track src="/test/html/body/video/track/src.found" kind="subtitles" srclang="en" label="English">
	</video>`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyVideoTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/video/track/src.found", navigationRequests[0].URL, "could not get correct url")

	})
	t.Run("applet", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<applet archive="/test/html/body/applet/archive.found"></applet>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyAppletTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/applet/archive.found", navigationRequests[0].URL, "could not get correct url")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<applet code = "Test" codebase="/test/html/body/applet/codebase.found"></applet>`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyAppletTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/applet/codebase.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("link", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<link rel=\"stylesheet\" href=\"/css/font-face.css\">"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyLinkHrefTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/css/font-face.css", navigationRequests[0].URL, "could not get correct url")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<link rel="prefetch" href="/test/html/head/link/href.found" />`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyLinkHrefTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/head/link/href.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("import map and speculation rules", func(t *testing.T) {
		urls := func(requests []*navigation.Request) (got []string) {
			for _, req := range requests {
				got = append(got, req.URL)
			}
			return got
		}
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<script type="importmap">{"imports":{"app":"/assets/app-7f3a.js","bad":42,"huge":1e400,"lib/":"https://cdn.example/lib/","empty":""},"scopes":{"/admin/":{"x":"./admin-x.js"},"/bad/":7},"integrity":{"/assets/chunk-a1b2.js":"sha384-abc","/assets/bad.js":5,"":""}}</script><script type="importmap">not json</script>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		require.ElementsMatch(t, []string{"https://security-crawl-maze.app/assets/app-7f3a.js", "https://cdn.example/lib/", "https://security-crawl-maze.app/html/body/xyz/admin-x.js", "https://security-crawl-maze.app/assets/chunk-a1b2.js"}, urls(bodyImportMapParser(resp)))

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<script type="speculationrules">{"tag":"site","prefetch":[{"urls":42},3,{"source":"list","urls":["/next",3,"pricing",""],"extra":1e400}],"prerender":[{"where":{"href_matches":"/docs/*"}},{"urls":["/docs/start"]}]}</script><script type="speculationrules">not json</script>`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		require.Equal(t, []string{"https://security-crawl-maze.app/next", "https://security-crawl-maze.app/html/body/xyz/pricing", "https://security-crawl-maze.app/docs/start"}, urls(bodySpeculationRulesParser(resp)))
	})
	t.Run("base", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<base href="/test/html/head/base/href.found">`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyBaseHrefTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/head/base/href.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("manifest", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<html xmlns="http://www.w3.org/1999/xhtml" manifest="/test/html/manifest.found">`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyHtmlManifestTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/manifest.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("doctype", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<!DOCTYPE html SYSTEM "/test/html/doctype.found">
<meta charset="utf-8">`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyHtmlDoctypeTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/doctype.found", navigationRequests[0].URL, "could not get correct url")

	})
	t.Run("import", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<IMPORT namespace="myNS" implementation="/test/html/head/import/implementation.found" /></IMPORT>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyImportImplementationTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/head/import/implementation.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("embed", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<embed src=\"/test/html/body/embed/src.found\"></embed>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyEmbedTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/embed/src.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("frame", func(t *testing.T) {
		//	var gotURL string
		//	// TODO: Fix test
		//	documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`
		//	<!DOCTYPE html>
		//	<meta charset="utf-8">
		//	<title>CrawlMaze - Testbed for Web Crawlers - frame tag</title>
		//	<h1>src attribute</h1>
		//	<frameset>
		//	  <frame src="/test/html/body/frameset/frame/src.found"></frame>
		//	</frameset>`))
		//	resp := navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		//	bodyFrameTagParser(resp, func(resp navigation.Request) {
		//		gotURL = resp.URL
		//	})
		//	require.Equal(t, "https://security-crawl-maze.app/test/html/body/frameset/frame/src.found", gotURL, "could not get correct url")
	})
	t.Run("iframe", func(t *testing.T) {
		t.Run("src", func(t *testing.T) {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<iframe src=\"/test/html/body/iframe/src.found\"></iframe>"))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			navigationRequests := bodyIframeTagParser(resp)
			require.Equal(t, "https://security-crawl-maze.app/test/html/body/iframe/src.found", navigationRequests[0].URL, "could not get correct url")
		})
		// the srcdoc attribute holds a document of its own, which ParseResponse
		// reads; TestParseSrcDocDocument covers it
	})
	t.Run("input", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<input type=\"image\" src=\"/test/html/body/input/src.found\" name=\"test\" value=\"test\">"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyInputSrcTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/input/src.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("isindex", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<isindex action=\"/test/html/body/isindex/action.found\"></isindex>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyIsindexActionTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/isindex/action.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("script", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<script src=\"/test/html/body/script/src.found\"></script>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyScriptSrcTagParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/script/src.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("button", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form id=\"test\"><button form=\"test\" formaction=\"/test/html/body/form/button/formaction.found\" type=\"submit\">CLICKME</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(false, nil, false)(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/body/form/button/formaction.found", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("input formaction", func(t *testing.T) {
		html := `<form action="/form-action"><input type="text" name="q"><button type="submit" formaction="/from-button">Go</button><input type="submit" formaction="/from-input-submit" value="Go"><input type="IMAGE" formaction="/from-input-image" src="/go.png"><input type="text" formaction="/not-a-button"><input type="submit" formaction=""></form>`
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(html))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(false, nil, false)(resp)
		got := map[string]string{}
		for _, r := range navigationRequests {
			got[r.URL] = r.Tag
		}
		require.Equal(t, map[string]string{
			"https://security-crawl-maze.app/from-button":       "button",
			"https://security-crawl-maze.app/from-input-submit": "input",
			"https://security-crawl-maze.app/from-input-image":  "input",
		}, got)
	})
	t.Run("input formaction submits the form like a button", func(t *testing.T) {
		html := `<form action="/form-action" method="GET"><input type="text" name="q" value="1"><input type="submit" name="op" value="save" formaction="/from-input" formmethod="post"><input type="image" name="img" value="x" formaction="/from-image" src="/go.png"></form>`
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(html))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 2)
		require.Equal(t, "input", navigationRequests[0].Tag)
		require.Equal(t, http.MethodPost, navigationRequests[0].Method, "formmethod must apply to an input submitter")
		require.Equal(t, "https://security-crawl-maze.app/from-input", navigationRequests[0].URL)
		require.Equal(t, "q=1&op=save", navigationRequests[0].Body)
		require.Equal(t, http.MethodGet, navigationRequests[1].Method)
		require.Equal(t, "https://security-crawl-maze.app/from-image?q=1", navigationRequests[1].URL, "an image button adds no name/value")
	})
	t.Run("form", func(t *testing.T) {
		t.Run("get", func(t *testing.T) {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/html/body/form/action-get.found\" method=\"GET\"><input type=\"text\" name=\"test1\" value=\"test\"><input type=\"text\" name=\"test2\" value=\"test\"></form>"))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			navigationRequests := bodyFormTagParser(nil, false)(resp)
			require.Equal(t, "https://security-crawl-maze.app/test/html/body/form/action-get.found?test1=test&test2=test", navigationRequests[0].URL, "could not get correct url")
		})
		t.Run("post", func(t *testing.T) {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/html/body/form/action-post.found\" method=\"POST\" enctype=\"multipart/form-data\"><input type=\"text\" name=\"test1\" value=\"test\"><input type=\"text\" name=\"test2\" value=\"test\"></form>"))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			navigationRequests := bodyFormTagParser(nil, false)(resp)
			require.Equal(t, "https://security-crawl-maze.app/test/html/body/form/action-post.found", navigationRequests[0].URL, "could not get correct url")
			require.Equal(t, "POST", navigationRequests[0].Method, "could not get correct method")
		})
	})

	t.Run("meta", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<meta http-equiv="Content-Security-Policy" content="script-src 'self'; report-uri /test/html/head/meta/content-csp">`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyMetaContentTagParser(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/html/head/meta/content-csp", navigationRequests[0].URL, "could not get correct url")
		require.Equal(t, "content-security-policy", navigationRequests[0].Attribute)

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<meta http-equiv="Content-Security-Policy-Report-Only" content="script-src 'self'; report-uri /csp-ro">`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyMetaContentTagParser(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/csp-ro", navigationRequests[0].URL)
		require.Equal(t, "content-security-policy-report-only", navigationRequests[0].Attribute)

		// a target the endpoint regex also matches is queued once, as a report target
		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<meta http-equiv="Content-Security-Policy-Report-Only" content="report-uri /csp/report.php ; default-src 'self'">`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyMetaContentTagParser(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "content-security-policy-report-only", navigationRequests[0].Attribute)

		//	var gotURL string
		//	documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<meta http-equiv=\"refresh\" content=\"10; url=/test/html/head/meta/content-redirect.found\">"))
		//	resp := navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		//	bodyMetaContentTagParser(resp, func(resp navigation.Request) {
		//		gotURL = resp.URL
		//	})
		//	require.Equal(t, "https://security-crawl-maze.app/test/html/head/meta/content-redirect.found", gotURL, "could not get correct url")
		//
		//	documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<meta name="msapplication-config" content="/test/html/head/meta/content-pinned-websites.found">`))
		//	resp = navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		//	bodyMetaContentTagParser(resp, func(resp navigation.Request) {
		//		gotURL = resp.URL
		//	})
		//	require.Equal(t, "https://security-crawl-maze.app/test/html/head/meta/content-pinned-websites.found", gotURL, "could not get correct url")
		//
		//	documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<meta name="copyright" content="<img src='/test/html/head/meta/content-reading-view.found'>">`))
		//	resp = navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		//	bodyMetaContentTagParser(resp, func(resp navigation.Request) {
		//		gotURL = resp.URL
		//	})
		//	require.Equal(t, "https://security-crawl-maze.app/test/html/head/meta/content-reading-view.found", gotURL, "could not get correct url")
	})
}

// Browsers strip leading and trailing ASCII whitespace from a script's type
// attribute and match importmap and speculationrules ASCII case-insensitively.
func TestImportMapAndSpeculationRulesScriptTypes(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/dir/")
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(`<script type=" IMPORTMAP ">{"imports":{"app":"/app.js"}}</script><script type="SpeculationRules">{"prefetch":[{"urls":["/next"]}]}</script>`))
	require.NoError(t, err)
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: doc}
	importMap := bodyImportMapParser(resp)
	require.Len(t, importMap, 1)
	require.Equal(t, "https://example.com/app.js", importMap[0].URL)
	speculation := bodySpeculationRulesParser(resp)
	require.Len(t, speculation, 1)
	require.Equal(t, "https://example.com/next", speculation[0].URL)
}

// Import map addresses and speculation-rule urls are parsed with the plain URL
// parser, so their queries go out as UTF-8 whatever the page charset.
func TestImportMapAndSpeculationRulesWriteQueryAsUTF8(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/app/")
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(`<script type="importmap">{"imports":{"app":"/app.js?q=` + "é" + `"},"integrity":{"/chunk-a1b2.js?q=` + "é" + `":"sha384-abc"}}</script><script type="speculationrules">{"prefetch":[{"urls":["/next?q=` + "é" + `"]}]}</script>`))
	require.NoError(t, err)
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: doc, Charset: "windows-1252"}
	var importMapURLs, speculationURLs []string
	for _, req := range bodyImportMapParser(resp) {
		importMapURLs = append(importMapURLs, req.URL)
	}
	require.ElementsMatch(t, []string{"https://example.com/app.js?q=%C3%A9", "https://example.com/chunk-a1b2.js?q=%C3%A9"}, importMapURLs)
	for _, req := range bodySpeculationRulesParser(resp) {
		speculationURLs = append(speculationURLs, req.URL)
	}
	require.Equal(t, []string{"https://example.com/next?q=%C3%A9"}, speculationURLs)
}

// NewResponseParser registers both body parsers.
func TestResponseParserReadsImportMapAndSpeculationRules(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/dir/")
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(`<script type="importmap">{"imports":{"app":"/app.js"}}</script><script type="speculationrules">{"prefetch":[{"urls":["/next"]}]}</script>`))
	require.NoError(t, err)
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{}}, Reader: doc}
	got := map[string]string{}
	for _, req := range NewResponseParser().ParseResponse(resp) {
		got[req.Attribute] = req.URL
	}
	require.Equal(t, "https://example.com/app.js", got["importmap"])
	require.Equal(t, "https://example.com/next", got["speculationrules"])
}

// The registry used to hold two byte-identical frame parsers, so every
// frame[src] produced the same navigation request twice. appendFiltered only
// drops invalid schemes, it does not deduplicate.
func TestResponseParserEmitsEachURLOnce(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/")

	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{
			name: "frame src",
			body: `<frameset><frame src="/test/html/body/frame/src.found"></frameset>`,
			want: "https://security-crawl-maze.app/test/html/body/frame/src.found",
		},
		{
			name: "area href",
			body: `<map name="map"><area shape="rect" coords="0,0,9,9" href="/test/html/body/map/area/href.found"></map>`,
			want: "https://security-crawl-maze.app/test/html/body/map/area/href.found",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			documentReader, err := goquery.NewDocumentFromReader(strings.NewReader(tc.body))
			require.NoError(t, err)
			resp := &navigation.Response{
				Resp:   &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{}},
				Reader: documentReader,
			}

			var got []string
			for _, req := range NewResponseParser().ParseResponse(resp) {
				if req.URL == tc.want {
					got = append(got, req.URL)
				}
			}
			require.Equal(t, []string{tc.want}, got, "the url should be found exactly once")
		})
	}
}

func TestScriptParsers(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/html/script/xyz/")

	t.Run("content", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<script>var endpoint='/test/html/script/content.do';</script>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := scriptContentRegexParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/script/content.do", navigationRequests[0].URL, "could not get correct url")
	})

	t.Run("js", func(t *testing.T) {
		parsed, _ = urlutil.Parse("https://security-crawl-maze.app/html/script/xyz/data.js")
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Body: "var endpoint='/test/html/script/body.do';"}
		navigationRequests := scriptJSFileRegexParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/script/body.do", navigationRequests[0].URL, "could not get correct url")

		parsed, _ = urlutil.Parse("https://security-crawl-maze.app/html/script/xyz/")
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{"Content-Type": []string{"application/javascript"}}}, Body: "var endpoint='/test/html/script/body-content-type.do';"}
		navigationRequests = scriptJSFileRegexParser(resp)
		require.Equal(t, "https://security-crawl-maze.app/test/html/script/body-content-type.do", navigationRequests[0].URL, "could not get correct url")

	})

	t.Run("case and ecmascript types", func(t *testing.T) {
		cases := []struct {
			name        string
			rawURL      string
			contentType string
			wantFound   bool
		}{
			{"uppercase js extension", "https://example.com/APP.JS", "application/octet-stream", true},
			{"uppercase css extension", "https://example.com/STYLE.CSS", "application/octet-stream", true},
			{"mixed case javascript content-type", "https://example.com/script", "Application/JavaScript; charset=utf-8", true},
			{"text ecmascript content-type", "https://example.com/script", "text/ecmascript", true},
			{"application ecmascript content-type", "https://example.com/script", "application/ecmascript", true},
			{"javascript content-type with version", "https://example.com/script", "text/javascript1.5", true},
			{"application javascript content-type with version", "https://example.com/script", "application/javascript1.5", true},
			{"non-js media type with javascript parameter", "https://example.com/plain", `text/plain; note="foo/javascript"`, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				u, err := urlutil.Parse(tc.rawURL)
				require.NoError(t, err)
				resp := &navigation.Response{
					Resp: &http.Response{
						Request: &http.Request{URL: u.URL},
						Header:  http.Header{"Content-Type": []string{tc.contentType}},
					},
					Body: "var endpoint='/api/found.do';",
				}
				got := scriptJSFileRegexParser(resp)
				if tc.wantFound {
					require.NotEmpty(t, got)
					require.Equal(t, "https://example.com/api/found.do", got[0].URL)
				} else {
					require.Empty(t, got)
				}
			})
		}
	})
}

func TestWebpackChunkParser(t *testing.T) {
	const runtime = `r.u=e=>"static/chunks/"+e+"."+{7:"ab"}[e]+".js",r.p=%q`
	chunksOf := func(scriptURL, rootHostname, body string) (got []string) {
		parsed, _ := urlutil.Parse(scriptURL)
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Body: body, RootHostname: rootHostname}
		for _, req := range webpackChunkParser(resp) {
			got = append(got, req.URL)
		}
		return got
	}
	chunks := func(scriptURL, rootHostname, publicPath string) []string {
		return chunksOf(scriptURL, rootHostname, fmt.Sprintf(runtime, publicPath))
	}

	require.Equal(t, []string{"https://cdn.example.net/x/static/chunks/7.ab.js"},
		chunks("https://example.com/static/chunks/webpack.js", "example.com", "https://cdn.example.net/x/"), "an absolute publicPath")
	require.Equal(t, []string{"https://cdn.example.net/app/_next/static/chunks/7.ab.js"},
		chunks("https://cdn.example.net/app/_next/static/chunks/webpack.js", "example.com", "/elsewhere/_next/"), "the runtime sits in the chunk folder")
	require.Equal(t, []string{"https://example.com/assets/static/chunks/7.ab.js"},
		chunks("https://example.com/js/runtime.js", "example.com", "/assets/"), "a root-relative publicPath on the crawled host")
	require.Equal(t, []string{"http://cdn.example.net/x/static/chunks/7.ab.js"},
		chunks("http://example.com/static/chunks/webpack.js", "example.com", "//cdn.example.net/x/"), "a protocol-relative publicPath keeps the script scheme")
	require.Empty(t, chunks("https://cdn.example.net/js/runtime.js", "example.com", "/assets/"), "a root-relative publicPath on another host")
	require.Equal(t, []string{"https://example.com/assets/static/chunks/7.ab.js"},
		chunks("https://example.com/static/chunks/runtime.js", "example.com", "/assets/"), "a usable publicPath wins over the runtime folder")
	require.Equal(t, []string{"https://example.com/app/assets/static/chunks/7.ab.js"},
		chunks("https://example.com/app/static/chunks/webpack.js", "example.com", "assets/"), "a relative literal publicPath")
	require.Equal(t, []string{"https://example.com/js/7.ab.js"},
		chunksOf("https://example.com/js/webpack.js", "example.com", `r.u=e=>e+"."+{7:"ab"}[e]+".js";r.p=scriptUrl;`), "a chunk filename with no directory")

	parsed, _ := urlutil.Parse("https://example.com/site.css")
	require.Empty(t, webpackChunkParser(&navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Body: fmt.Sprintf(runtime, "/")}))

	parsed, _ = urlutil.Parse("https://example.com/assets/runtime")
	script := &navigation.Response{
		Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{"Content-Type": []string{"text/javascript"}}},
		Body: fmt.Sprintf(runtime, "/assets/"),
	}
	require.Equal(t, []string{"https://example.com/assets/static/chunks/7.ab.js"}, urlsOf(webpackChunkParser(script)), "a JavaScript Content-Type allows a URL without .js")
	script.Resp.Header = nil
	require.Empty(t, webpackChunkParser(script), "a URL without .js needs a JavaScript Content-Type")
}

func urlsOf(requests []*navigation.Request) (got []string) {
	for _, req := range requests {
		got = append(got, req.URL)
	}
	return got
}

func TestNextBuildManifestParser(t *testing.T) {
	const body = `self.__BUILD_MANIFEST={"/":["static/chunks/pages/index-1.js"],"/admin":["static/chunks/pages/admin-2.js"],"/post/[id]":["static/chunks/pages/post-3.js"]};`
	manifest := func(rawURL string) *navigation.Response {
		parsed, _ := urlutil.Parse(rawURL)
		return &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Body: body}
	}
	urls := func(requests []*navigation.Request) (got []string) {
		for _, req := range requests {
			got = append(got, req.URL)
		}
		return got
	}

	t.Run("chunks resolve against _next, routes against the root", func(t *testing.T) {
		require.Equal(t, []string{
			"https://example.com/",
			"https://example.com/admin",
			"https://example.com/_next/static/chunks/pages/index-1.js",
			"https://example.com/_next/static/chunks/pages/admin-2.js",
			"https://example.com/_next/static/chunks/pages/post-3.js",
		}, urls(nextBuildManifestParser(manifest("https://example.com/_next/static/b1d/_buildManifest.js"))))
	})

	t.Run("same host routes with RootHostname set", func(t *testing.T) {
		resp := manifest("https://example.com/_next/static/b1d/_buildManifest.js")
		resp.RootHostname = "example.com"
		require.Equal(t, []string{
			"https://example.com/",
			"https://example.com/admin",
			"https://example.com/_next/static/chunks/pages/index-1.js",
			"https://example.com/_next/static/chunks/pages/admin-2.js",
			"https://example.com/_next/static/chunks/pages/post-3.js",
		}, urls(nextBuildManifestParser(resp)))
	})

	t.Run("basePath", func(t *testing.T) {
		got := urls(nextBuildManifestParser(manifest("https://example.com/docs/_next/static/b1d/_buildManifest.js")))
		require.Contains(t, got, "https://example.com/docs/admin")
		require.Contains(t, got, "https://example.com/docs/_next/static/chunks/pages/admin-2.js")
	})

	t.Run("basePath rewrites already carry it", func(t *testing.T) {
		const rewriteBody = `self.__BUILD_MANIFEST={"/about":["static/chunks/pages/about-1.js"],"/plain":["static/chunks/pages/plain-1.js"],__rewrites:{afterFiles:[{source:"/docs/alias",destination:"/docs/target"},{source:"/outside",destination:"/plain"}]}};`
		parsed, _ := urlutil.Parse("https://example.com/docs/_next/static/b1d/_buildManifest.js")
		got := urls(nextBuildManifestParser(&navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Body: rewriteBody}))
		require.Subset(t, got, []string{
			"https://example.com/docs/about",
			"https://example.com/docs/plain",
			"https://example.com/docs/alias",
			"https://example.com/docs/target",
			"https://example.com/outside",
			"https://example.com/plain",
		}, "a basePath: false rewrite is outside the basePath")
		require.NotContains(t, got, "https://example.com/docs/docs/alias")
	})

	t.Run("relative assetPrefix keeps routes at the root", func(t *testing.T) {
		const assetBody = `self.__BUILD_MANIFEST=function(c){return{__rewrites:{afterFiles:[],beforeFiles:[{has:void 0,source:"/assets/_next/:path+",destination:"/_next/:path+"}],fallback:[]},"/":["static/chunks/pages/index-1.js"],"/admin":["static/chunks/pages/admin-2.js"]}}(c);`
		parsed, _ := urlutil.Parse("https://example.com/assets/_next/static/b1d/_buildManifest.js")
		resp := &navigation.Response{
			Resp:         &http.Response{Request: &http.Request{URL: parsed.URL}},
			Body:         assetBody,
			RootHostname: "example.com",
		}
		require.Equal(t, []string{
			"https://example.com/",
			"https://example.com/admin",
			"https://example.com/assets/_next/static/chunks/pages/index-1.js",
			"https://example.com/assets/_next/static/chunks/pages/admin-2.js",
		}, urls(nextBuildManifestParser(resp)))
	})

	t.Run("absolute rewrite destination stays absolute", func(t *testing.T) {
		const rewriteBody = `self.__BUILD_MANIFEST={"/":["static/chunks/pages/index-1.js"],__rewrites:{afterFiles:[{source:"/api/proxy",destination:"https://api.example.com/v1"}]}};`
		parsed, _ := urlutil.Parse("https://example.com/_next/static/b1d/_buildManifest.js")
		resp := &navigation.Response{
			Resp:         &http.Response{Request: &http.Request{URL: parsed.URL}},
			Body:         rewriteBody,
			RootHostname: "example.com",
		}
		got := urls(nextBuildManifestParser(resp))
		require.Contains(t, got, "https://api.example.com/v1")
		require.NotContains(t, got, "https://example.com/https://api.example.com/v1")
	})

	t.Run("same-site redirected host keeps routes", func(t *testing.T) {
		resp := manifest("https://www.example.com/_next/static/b1d/_buildManifest.js")
		resp.RootHostname = "example.com"
		got := urls(nextBuildManifestParser(resp))
		require.Contains(t, got, "https://www.example.com/admin")
		require.Contains(t, got, "https://www.example.com/_next/static/chunks/pages/admin-2.js")
		require.NotContains(t, got, "https://example.com/admin")
	})

	t.Run("regex parsers leave the manifest alone", func(t *testing.T) {
		resp := manifest("https://example.com/_next/static/b1d/_buildManifest.js")
		resp.Resp.Header = http.Header{"Content-Type": []string{"application/javascript"}}
		require.Empty(t, scriptJSFileRegexParser(resp))
		require.Empty(t, bodyScrapeEndpointsParser(resp))
	})

	t.Run("manifest parser runs through InitWithOptions", func(t *testing.T) {
		p := NewResponseParser()
		p.InitWithOptions(&Options{ScrapeJSResponses: true})
		resp := manifest("https://example.com/_next/static/b1d/_buildManifest.js")
		resp.Resp.Header = http.Header{"Content-Type": []string{"application/javascript"}}
		resp.RootHostname = "example.com"
		got := urls(p.ParseResponse(resp))
		require.Contains(t, got, "https://example.com/admin")
		require.Contains(t, got, "https://example.com/_next/static/chunks/pages/admin-2.js")
		require.NotContains(t, got, "https://example.com/_next/static/b1d/static/chunks/pages/admin-2.js")
	})

	t.Run("a manifest on another host queues chunks only", func(t *testing.T) {
		resp := manifest("https://cdn.example.net/_next/static/b1d/_buildManifest.js")
		resp.RootHostname = "example.com"
		got := urls(nextBuildManifestParser(resp))
		require.Equal(t, []string{
			"https://cdn.example.net/_next/static/chunks/pages/index-1.js",
			"https://cdn.example.net/_next/static/chunks/pages/admin-2.js",
			"https://cdn.example.net/_next/static/chunks/pages/post-3.js",
		}, got)
	})

	t.Run("a seed that redirects to its www host keeps the routes", func(t *testing.T) {
		resp := manifest("https://www.example.com/_next/static/b1d/_buildManifest.js")
		resp.RootHostname = "example.com"
		require.Contains(t, urls(nextBuildManifestParser(resp)), "https://www.example.com/admin")
	})

	t.Run("other scripts are not read as manifests", func(t *testing.T) {
		require.Empty(t, nextBuildManifestParser(manifest("https://example.com/_next/static/chunks/main.js")))
	})
}

func TestViteMapDepsParser(t *testing.T) {
	const body = `import("./b-2.js");const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/chunks/a-1.js","./b-2.js","assets/style-3.css"])))=>i.map(i=>d[i]);new URL("assets/chunks/a-1.js",import.meta.url)`
	response := func(rawURL, contentType string) *navigation.Response {
		parsed, _ := urlutil.Parse(rawURL)
		return &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{"Content-Type": []string{contentType}}}, Body: body}
	}
	urls := func(requests []*navigation.Request) (got []string) {
		for _, req := range requests {
			got = append(got, req.URL)
		}
		return got
	}
	count := func(got []string, want string) (n int) {
		for _, u := range got {
			if u == want {
				n++
			}
		}
		return n
	}
	require.Contains(t, utils.ExtractRelativeEndpoints(body), "assets/chunks/a-1.js", "the extractor sees the entry, so the exclusion below is exercised")

	t.Run("base from the bundle path", func(t *testing.T) {
		require.Equal(t, []string{
			"https://example.com/docs/assets/chunks/a-1.js",
			"https://example.com/docs/assets/chunks/b-2.js",
			"https://example.com/docs/assets/style-3.css",
		}, urls(viteMapDepsParser(response("https://example.com/docs/assets/chunks/main.js", "application/javascript"))))
	})

	t.Run("base shared with a bundle outside the chunk folder", func(t *testing.T) {
		for _, tc := range []struct {
			bundle string
			want   string
		}{
			{"https://example.com/assets/main.js", "https://example.com/assets/chunks/a-1.js"},
			{"https://example.com/docs/assets/index-abc.js", "https://example.com/docs/assets/chunks/a-1.js"},
		} {
			resp := response(tc.bundle, "application/javascript")
			resp.Body = `const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/chunks/a-1.js"])))=>i.map(i=>d[i]);`
			require.Equal(t, []string{tc.want}, urls(viteMapDepsParser(resp)), tc.bundle)
			for _, got := range [][]string{urls(scriptJSFileRegexParser(resp)), urls(bodyScrapeEndpointsParser(resp))} {
				require.Empty(t, got, tc.bundle)
			}
		}
	})

	t.Run("jsluice skips the map when both parsers run", func(t *testing.T) {
		parsed := NewResponseParser()
		parsed.InitWithOptions(&Options{ScrapeJSResponses: true, ScrapeJSLuiceResponses: true})
		resp := response("https://example.com/docs/assets/chunks/main.js", "application/javascript")
		resp.Body = `const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/chunks/a-1.js"])))=>i.map(i=>d[i]);`
		require.Equal(t, []string{"https://example.com/docs/assets/chunks/a-1.js"}, urls(parsed.ParseResponse(resp)))
	})

	t.Run("jsluice alone still queues the resolved entry", func(t *testing.T) {
		parsed := NewResponseParser()
		parsed.InitWithOptions(&Options{ScrapeJSLuiceResponses: true})
		resp := response("https://example.com/docs/assets/chunks/main.js", "application/javascript")
		resp.Body = `const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/chunks/a-1.js"])))=>i.map(i=>d[i]);`
		require.Equal(t, []string{"https://example.com/docs/assets/chunks/a-1.js"}, urls(parsed.ParseResponse(resp)))
	})

	t.Run("duplicate entries yield one request", func(t *testing.T) {
		resp := response("https://example.com/docs/assets/chunks/main.js", "application/javascript")
		resp.Body = `const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/chunks/a-1.js","assets/chunks/a-1.js"])))=>i.map(i=>d[i]);`
		require.Equal(t, []string{"https://example.com/docs/assets/chunks/a-1.js"}, urls(viteMapDepsParser(resp)))
	})

	t.Run("regex parsers skip only the map", func(t *testing.T) {
		resp := response("https://example.com/docs/assets/chunks/main.js", "application/javascript")
		for _, got := range [][]string{urls(scriptJSFileRegexParser(resp)), urls(bodyScrapeEndpointsParser(resp))} {
			// the new URL() outside the map is still read against the bundle
			require.Equal(t, 1, count(got, "https://example.com/docs/assets/chunks/assets/chunks/a-1.js"))
		}
	})

	t.Run("the map alone yields no bundle-relative reading", func(t *testing.T) {
		resp := response("https://example.com/docs/assets/chunks/main.js", "application/javascript")
		resp.Body = strings.Split(body, "new URL(")[0]
		for _, got := range [][]string{urls(scriptJSFileRegexParser(resp)), urls(bodyScrapeEndpointsParser(resp))} {
			require.NotContains(t, got, "https://example.com/docs/assets/chunks/assets/chunks/a-1.js")
		}
	})

	t.Run("entries pointing to different bases leave it unknown", func(t *testing.T) {
		resp := response("https://example.com/assets/chunks/main.js", "application/javascript")
		resp.Body = `const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["chunks/x-1.js","assets/chunks/y-2.js"])))=>i.map(i=>d[i]);`
		require.Empty(t, viteMapDepsParser(resp))
	})

	t.Run("an escaped folder name stays escaped", func(t *testing.T) {
		require.Contains(t, urls(viteMapDepsParser(response("https://example.com/docs%23v1/assets/chunks/main.js", "application/javascript"))), "https://example.com/docs%23v1/assets/chunks/a-1.js")
	})

	t.Run("an escaped entry is decoded, not lost", func(t *testing.T) {
		resp := response("https://example.com/docs/assets/chunks/main.js", "application/javascript")
		resp.Body = `const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/chunks/a-1.js","./b\u002d2.js"])))=>i.map(i=>d[i]);`
		require.Contains(t, urls(viteMapDepsParser(resp)), "https://example.com/docs/assets/chunks/b-2.js")
	})

	t.Run("unknown base leaves the map to the regex parsers", func(t *testing.T) {
		resp := response("https://example.com/docs/main.js", "application/javascript")
		resp.Body = strings.Split(body, "new URL(")[0]
		require.Empty(t, viteMapDepsParser(resp))
		require.Contains(t, urls(scriptJSFileRegexParser(resp)), "https://example.com/docs/assets/chunks/a-1.js")
	})

	t.Run("an inline map in html is left to the body scraper", func(t *testing.T) {
		resp := response("https://example.com/docs/assets/chunks/index.html", "text/html")
		resp.Body = strings.Split(body, "new URL(")[0]
		require.Empty(t, viteMapDepsParser(resp))
		require.Contains(t, urls(bodyScrapeEndpointsParser(resp)), "https://example.com/docs/assets/chunks/assets/chunks/a-1.js")
	})
}

func TestSourceMapParsers(t *testing.T) {
	jsResp := func(rawURL, body string, header http.Header) *navigation.Response {
		parsed, _ := urlutil.Parse(rawURL)
		return &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: header}, Body: body}
	}
	urls := func(requests []*navigation.Request) (got []string) {
		for _, req := range requests {
			got = append(got, req.URL)
		}
		return got
	}

	t.Run("comment queues the map next to the script", func(t *testing.T) {
		requests := scriptJSFileSourceMapParser(jsResp("https://example.com/static/app.min.js", "!function(){}();\n//# sourceMappingURL=app.min.js.map\n", nil))
		require.Equal(t, []string{"https://example.com/static/app.min.js.map"}, urls(requests))
		require.Equal(t, "js", requests[0].Tag)
		require.Equal(t, "sourcemap", requests[0].Attribute)
		require.Equal(t, "https://example.com/static/app.min.js", requests[0].Source)
	})

	t.Run("header wins over the comment", func(t *testing.T) {
		requests := scriptJSFileSourceMapParser(jsResp("https://example.com/static/app.min.js", "//# sourceMappingURL=app.min.js.map", http.Header{"Sourcemap": []string{"/maps/app.map"}}))
		require.Equal(t, []string{"https://example.com/maps/app.map"}, urls(requests))
	})

	t.Run("data uri map is read in place", func(t *testing.T) {
		body := "//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozLCJzb3VyY2VzQ29udGVudCI6WyJmZXRjaChcIi9hcGkvaW5saW5lXCIpIl19"
		requests := scriptJSFileSourceMapParser(jsResp("https://example.com/static/vendor.js", body, nil))
		require.Equal(t, []string{"https://example.com/api/inline"}, urls(requests))
		require.Equal(t, "sourcemap", requests[0].Tag)
		require.Equal(t, "regex", requests[0].Attribute)
	})

	t.Run("stylesheets and pages are skipped", func(t *testing.T) {
		require.Empty(t, scriptJSFileSourceMapParser(jsResp("https://example.com/site.css", "/*# sourceMappingURL=site.css.map */\n//# sourceMappingURL=site.css.map", nil)))
		require.Empty(t, scriptJSFileSourceMapParser(jsResp("https://example.com/page", "//# sourceMappingURL=page.map", http.Header{"Content-Type": []string{"text/html"}})))
	})

	t.Run("extensionless js mime types are accepted", func(t *testing.T) {
		for _, contentType := range []string{
			"application/x-javascript",
			"application/ecmascript; charset=utf-8",
			"text/ecmascript",
		} {
			requests := scriptJSFileSourceMapParser(jsResp("https://example.com/bundle", "//# sourceMappingURL=bundle.map\n", http.Header{"Content-Type": []string{contentType}}))
			require.Equal(t, []string{"https://example.com/bundle.map"}, urls(requests), contentType)
			require.Equal(t, "sourcemap", requests[0].Attribute, contentType)
		}
	})

	t.Run("sourcemap parser runs before regex parser to preserve sourcemap attribute on dedup", func(t *testing.T) {
		p := NewResponseParser()
		p.InitWithOptions(&Options{ScrapeJSResponses: true})
		body := "const mapUrl = \"/static/app.min.js.map\";\n//# sourceMappingURL=/static/app.min.js.map\n"
		requests := p.ParseResponse(jsResp("https://example.com/static/app.min.js", body, http.Header{"Content-Type": []string{"application/javascript"}}))
		var firstMapReq *navigation.Request
		for _, req := range requests {
			if req.URL == "https://example.com/static/app.min.js.map" {
				firstMapReq = req
				break
			}
		}
		require.NotNil(t, firstMapReq)
		require.Equal(t, "sourcemap", firstMapReq.Attribute)
	})

	t.Run("map sources yield endpoints", func(t *testing.T) {
		body := `{"version":3,"sources":["webpack:///src/api.ts","webpack:///src/admin.ts"],"sourcesContent":["export const users = () => fetch(\"/api/v2/internal/users\");","axios.post('/api/v2/admin/reset', body);"],"mappings":"AAAA"}`
		requests := sourceMapParser(jsResp("https://example.com/static/app.min.js.map", body, nil))
		require.ElementsMatch(t, []string{"https://example.com/api/v2/internal/users", "https://example.com/api/v2/admin/reset"}, urls(requests))
		for _, req := range requests {
			require.Equal(t, "sourcemap", req.Tag)
			require.Equal(t, "regex", req.Attribute)
			require.Equal(t, "https://example.com/static/app.min.js.map", req.Source)
		}
	})

	t.Run("other json and broken maps yield nothing", func(t *testing.T) {
		require.Empty(t, sourceMapParser(jsResp("https://example.com/api/data", `{"items":["/not/a/map"]}`, nil)))
		require.Empty(t, sourceMapParser(jsResp("https://example.com/app.js.map", `{"version":3,"sourcesContent":["fetch('/api/cut`, nil)))
	})
}

func TestOpenAPISpecParser(t *testing.T) {
	newResp := func(rawURL, body string) *navigation.Response {
		parsed, _ := urlutil.Parse(rawURL)
		return &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Body: body}
	}

	t.Run("spec endpoints resolve against the spec", func(t *testing.T) {
		resp := newResp("https://example.com/docs/openapi.json", `{"openapi":"3.0.0","servers":[{"url":"/api"}],"paths":{"/users":{"get":{}},"/purge":{"delete":{}}}}`)
		requests := openAPISpecParser(resp)
		require.Len(t, requests, 1)
		require.Equal(t, "https://example.com/api/users", requests[0].URL)
		require.Equal(t, "openapi", requests[0].Tag)
		require.Equal(t, "path", requests[0].Attribute)
		require.Equal(t, "https://example.com/docs/openapi.json", requests[0].Source)
	})

	t.Run("yaml needs a yaml path", func(t *testing.T) {
		spec := "swagger: \"2.0\"\npaths:\n  /orders:\n    get: {}\n"
		require.Len(t, openAPISpecParser(newResp("https://example.com/swagger.yaml", spec)), 1)
		require.Empty(t, openAPISpecParser(newResp("https://example.com/notes", spec)))
	})

	t.Run("other documents are ignored", func(t *testing.T) {
		require.Empty(t, openAPISpecParser(newResp("https://example.com/", `<html>swagger paths</html>`)))
		require.Empty(t, openAPISpecParser(newResp("https://example.com/data.json", `{"paths":["/a"],"note":"openapi"}`)))
	})
}

func TestGraphQLOperationParser(t *testing.T) {
	jsResp := func(rawURL, contentType, body string) *navigation.Response {
		parsed, _ := urlutil.Parse(rawURL)
		return &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{"Content-Type": []string{contentType}}}, Body: body}
	}
	const bundle = `a.uri="/api/graphql";q("query viewer($id: ID!) { node(id: $id) { id } }");m("mutation drop { drop }")`

	t.Run("a query is posted to the endpoint the script names", func(t *testing.T) {
		requests := graphQLOperationParser(jsResp("https://app.example/assets/main.js", "", bundle))
		require.Len(t, requests, 1)
		require.Equal(t, http.MethodPost, requests[0].Method)
		require.Equal(t, "https://app.example/api/graphql", requests[0].URL)
		require.Equal(t, `{"query":"query viewer($id: ID!) { node(id: $id) { id } }","operationName":"viewer","variables":{"id":"1"}}`, requests[0].Body)
		require.Equal(t, map[string]string{"Content-Type": "application/json"}, requests[0].Headers)
		require.Equal(t, "graphql", requests[0].Tag)
		require.Equal(t, "query", requests[0].Attribute)
		require.Equal(t, "https://app.example/assets/main.js", requests[0].Source)
	})

	t.Run("no endpoint in the script, or not a script, queues nothing", func(t *testing.T) {
		require.Empty(t, graphQLOperationParser(jsResp("https://app.example/assets/chunk.js", "", `q("query viewer { me { id } }")`)))
		require.Empty(t, graphQLOperationParser(jsResp("https://app.example/page", "text/html", bundle)))
		require.Len(t, graphQLOperationParser(jsResp("https://app.example/bundle", "text/javascript", bundle)), 1)
		require.Len(t, graphQLOperationParser(jsResp("https://app.example/static/MAIN.JS", "", bundle)), 1)
		require.Len(t, graphQLOperationParser(jsResp("https://app.example/bundle", "application/ecmascript", bundle)), 1)
	})

	t.Run("inline scripts and protocol-relative endpoints are scanned", func(t *testing.T) {
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(`<html><body><script>const e="//api.example.com/graphql?client=web";const q="query viewer { viewer { id } }";</script></body></html>`))
		require.NoError(t, err)
		resp := jsResp("https://app.example/page", "text/html", "")
		resp.Reader = doc
		requests := graphQLOperationParser(resp)
		require.Len(t, requests, 1)
		require.Equal(t, http.MethodPost, requests[0].Method)
		require.Equal(t, "https://api.example.com/graphql?client=web", requests[0].URL)
	})

	t.Run("inline scripts share one response-wide byte budget", func(t *testing.T) {
		frag := strings.Repeat("a ", 4<<10)
		var script strings.Builder
		script.WriteString(`const e="/api/graphql";var f="fragment F on Query { ` + frag + `}";`)
		for i := range 200 {
			fmt.Fprintf(&script, `q("query Q%d { x { ...F } }");`, i)
		}
		var html strings.Builder
		html.WriteString("<html><body>")
		for range 6 {
			html.WriteString("<script>")
			html.WriteString(script.String())
			html.WriteString("</script>")
		}
		html.WriteString(`<script>const e="/api/graphql";const q="query AfterCap { id }";</script>`)
		html.WriteString("</body></html>")
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(html.String()))
		require.NoError(t, err)
		resp := jsResp("https://app.example/page", "text/html", "")
		resp.Reader = doc
		requests := graphQLOperationParser(resp)
		require.NotEmpty(t, requests)
		total := 0
		for _, req := range requests {
			total += len(req.Body)
			require.NotContains(t, req.Body, "AfterCap", "inline script scanning stops once the budget is hit")
		}
		require.LessOrEqual(t, total, maxGraphQLResponseBytes)
	})

	t.Run("ScrapeJSResponses registers the GraphQL parser", func(t *testing.T) {
		p := NewResponseParser()
		p.InitWithOptions(&Options{ScrapeJSResponses: true})
		requests := p.ParseResponse(jsResp("https://app.example/assets/main.js", "application/javascript", bundle))
		var graphQL []*navigation.Request
		for _, req := range requests {
			if req.Tag == "graphql" {
				graphQL = append(graphQL, req)
			}
		}
		require.Len(t, graphQL, 1)
		require.Equal(t, http.MethodPost, graphQL[0].Method)
		require.Equal(t, "https://app.example/api/graphql", graphQL[0].URL)
	})
}

func TestWSDLParsers(t *testing.T) {
	newResp := func(rawURL string, status int, body string) *navigation.Response {
		parsed, _ := urlutil.Parse(rawURL)
		return &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, StatusCode: status, Body: body}
	}
	urls := func(requests []*navigation.Request) (got []string) {
		for _, req := range requests {
			got = append(got, req.URL)
		}
		return got
	}

	t.Run("a wsdl document queues its addresses and imports", func(t *testing.T) {
		body := `<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:xsd="http://www.w3.org/2001/XMLSchema">` +
			`<wsdl:types><xsd:schema><xsd:import schemaLocation="Types.xsd"/></xsd:schema></wsdl:types>` +
			`<wsdl:service name="S"><wsdl:port name="P" binding="tns:B"><soap:address location="https://shop.example/svc/Orders.asmx"/></wsdl:port></wsdl:service></wsdl:definitions>`
		requests := wsdlParser(newResp("https://shop.example/svc/Orders.asmx?wsdl", 200, body))
		require.Equal(t, []string{"https://shop.example/svc/Types.xsd", "https://shop.example/svc/Orders.asmx"}, urls(requests))
		require.Equal(t, "wsdl", requests[0].Tag)
		require.Equal(t, "location", requests[0].Attribute)
		require.Equal(t, "https://shop.example/svc/Orders.asmx?wsdl", requests[0].Source)
	})

	t.Run("other documents are ignored", func(t *testing.T) {
		require.Empty(t, wsdlParser(newResp("https://shop.example/", 200, `<html><a href="/x">wsdl definitions</a></html>`)))
		require.Empty(t, NewResponseParser().ParseResponse(newResp("https://shop.example/", 200, `<html><a href="/x">wsdl definitions</a></html>`)))
	})

	t.Run("a wsdl document is parsed through the response parser", func(t *testing.T) {
		body := `<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">` +
			`<wsdl:service name="S"><wsdl:port name="P" binding="tns:B"><soap:address location="https://shop.example/svc/Orders.asmx"/></wsdl:port></wsdl:service></wsdl:definitions>`
		requests := NewResponseParser().ParseResponse(newResp("https://shop.example/svc/Orders.asmx?wsdl", 200, body))
		require.Contains(t, urls(requests), "https://shop.example/svc/Orders.asmx")
	})

	t.Run("a standalone schema document queues its imports", func(t *testing.T) {
		body := `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:include schemaLocation="common.xsd"/></xs:schema>`
		requests := NewResponseParser().ParseResponse(newResp("https://shop.example/svc/types.xsd", 200, body))
		require.Contains(t, urls(requests), "https://shop.example/svc/common.xsd")
	})

	t.Run("an empty service response still asks for its wsdl", func(t *testing.T) {
		requests := NewResponseParser().ParseResponse(newResp("https://billing.example/Billing.svc", 500, ""))
		require.Contains(t, urls(requests), "https://billing.example/Billing.svc?wsdl")
	})

	t.Run("a service asks for its wsdl", func(t *testing.T) {
		require.Equal(t, []string{"https://shop.example/svc/Orders.asmx?wsdl"}, urls(soapServiceParser(newResp("https://shop.example/svc/Orders.asmx", 200, "help page"))))
		require.Equal(t, []string{"https://billing.example/Billing.SVC?wsdl"}, urls(soapServiceParser(newResp("https://billing.example/Billing.SVC", 500, ""))))
		require.Empty(t, soapServiceParser(newResp("https://shop.example/svc/Orders.asmx?wsdl", 200, "")), "already a wsdl request")
		require.Empty(t, soapServiceParser(newResp("https://shop.example/svc/Orders.asmx/GetOrder", 200, "")), "an operation, not the service")
		require.Empty(t, soapServiceParser(newResp("https://shop.example/svc/Missing.asmx", 404, "")), "no service there")
		require.Empty(t, soapServiceParser(newResp("https://shop.example/index.html", 200, "")))
		for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect} {
			require.Empty(t, soapServiceParser(newResp("https://shop.example/svc/Orders.asmx", status, "")), "a redirect is not the service")
		}
	})
}

func TestRegexBodyParsers(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/contact")
	t.Run("regexbody", func(t *testing.T) {
		output.CustomFieldsMap = make(map[string]output.CustomFieldConfig)
		resp := &navigation.Response{
			Resp:  &http.Response{Request: &http.Request{URL: parsed.URL}},
			Depth: 0,
			Body:  "some content contact@example.com",
		}

		// set required regex
		output.CustomFieldsMap["email"] = output.CustomFieldConfig{
			Name:         "email",
			Type:         "regex",
			Part:         "body",
			CompileRegex: []*regexp.Regexp{regexp.MustCompile(`([a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+\.[a-zA-Z0-9_-]+)`)},
		}

		navigationRequests := customFieldRegexParser(resp)
		var requireFields = map[string][]string{"email": {"contact@example.com"}}
		require.Equal(t, requireFields, navigationRequests[0].CustomFields, "could not get correct url")
	})
	t.Run("regexheader", func(t *testing.T) {
		output.CustomFieldsMap = make(map[string]output.CustomFieldConfig)
		resp := &navigation.Response{
			Resp: &http.Response{Request: &http.Request{URL: parsed.URL},
				Header: http.Header{
					"server": []string{"ECS (dcb/7F84)"},
				},
			},
		}

		// set required regex
		output.CustomFieldsMap["server"] = output.CustomFieldConfig{
			Name:         "server",
			Type:         "regex",
			Part:         "header",
			CompileRegex: []*regexp.Regexp{regexp.MustCompile(`server: ECS`)},
		}

		navigationRequests := customFieldRegexParser(resp)
		var requireFields = map[string][]string{"server": {"server: ECS"}}
		require.Equal(t, requireFields, navigationRequests[0].CustomFields, "could not get correct url")
	})

	t.Run("regexresponse", func(t *testing.T) {
		output.CustomFieldsMap = make(map[string]output.CustomFieldConfig)
		resp := &navigation.Response{
			Resp: &http.Response{Request: &http.Request{URL: parsed.URL},
				Header: http.Header{
					"server": []string{"ECS (dcb/7F84)"},
				},
			},
			Body: "some content contact@example.com",
		}

		// set required regex
		output.CustomFieldsMap["server"] = output.CustomFieldConfig{
			Name:         "server",
			Type:         "regex",
			Part:         "response",
			CompileRegex: []*regexp.Regexp{regexp.MustCompile(`ECS`)},
		}
		output.CustomFieldsMap["email"] = output.CustomFieldConfig{
			Name:         "email",
			Type:         "regex",
			Part:         "response",
			CompileRegex: []*regexp.Regexp{regexp.MustCompile(`([a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+\.[a-zA-Z0-9_-]+)`)},
		}

		navigationRequests := customFieldRegexParser(resp)
		var requireFields = map[string][]string{"server": {"ECS"}, "email": {"contact@example.com"}}
		require.Equal(t, requireFields, navigationRequests[0].CustomFields, "could not get correct url")
	})

	t.Run("negativegroup", func(t *testing.T) {
		output.CustomFieldsMap = make(map[string]output.CustomFieldConfig)
		resp := &navigation.Response{
			Resp: &http.Response{Request: &http.Request{URL: parsed.URL}},
			Body: "token=abc123",
		}
		output.CustomFieldsMap["token"] = output.CustomFieldConfig{
			Name:         "token",
			Type:         "regex",
			Part:         "body",
			Group:        -1,
			CompileRegex: []*regexp.Regexp{regexp.MustCompile(`token=([a-z0-9]+)`)},
		}

		navigationRequests := customFieldRegexParser(resp)
		require.Empty(t, navigationRequests)
	})
}

func TestHtmxBodyParser(t *testing.T) {
	parsed, _ := urlutil.Parse("https://htmx.org/examples/")

	t.Run("hx-get", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<button hx-get="/contact/1/edit" class="btn primary">Click To Edit</button>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyHtmxAttrParser(resp)
		require.Equal(t, "https://htmx.org/contact/1/edit", navigationRequests[0].URL, "could not get correct url")
		require.Equal(t, "GET", navigationRequests[0].Method, "could not get correct method")
	})
	t.Run("hx-post", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<form id="checked-contacts" hx-post="/users" hx-swap="outerHTML settle:3s" hx-target="#toast">`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyHtmxAttrParser(resp)
		require.Equal(t, "https://htmx.org/users", navigationRequests[0].URL, "could not get correct url")
		require.Equal(t, "POST", navigationRequests[0].Method, "could not get correct method")
	})
	t.Run("hx-put", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<button hx-put="/account" hx-target="body">`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyHtmxAttrParser(resp)
		require.Equal(t, "https://htmx.org/account", navigationRequests[0].URL, "could not get correct url")
		require.Equal(t, "PUT", navigationRequests[0].Method, "could not get correct method")

	})
	t.Run("hx-patch", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<button hx-patch="/account" hx-target="body">`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyHtmxAttrParser(resp)
		require.Equal(t, "https://htmx.org/account", navigationRequests[0].URL, "could not get correct url")
		require.Equal(t, "PATCH", navigationRequests[0].Method, "could not get correct method")
	})
	t.Run("multiple-attributes", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<button hx-get="/contact/1" hx-post="/contact/1/save" hx-target="body">`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyHtmxAttrParser(resp)
		require.Len(t, navigationRequests, 2, "every hx- attribute should yield its own request")
		require.Equal(t, "https://htmx.org/contact/1", navigationRequests[0].URL, "could not get correct url")
		require.Equal(t, "GET", navigationRequests[0].Method, "could not get correct method")
		require.Equal(t, "https://htmx.org/contact/1/save", navigationRequests[1].URL, "could not get correct url")
		require.Equal(t, "POST", navigationRequests[1].Method, "could not get correct method")
	})
}

func TestDataURIFiltering(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/test")

	t.Run("data-uri-filtering", func(t *testing.T) {
		// Test various HTML elements with data URIs to ensure they're filtered out by ParseResponse
		htmlContent := `
			<img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8/5+hHgAHggJ/PchI7wAAAABJRU5ErkJggg==">
			<a href="data:text/html,<h1>Hello</h1>">Data Link</a>
			<link href="data:text/css,body{color:red}">
			<script src="data:application/javascript,console.log('test')"></script>
			<iframe src="data:text/html,<p>Test</p>"></iframe>
			<object data="data:application/pdf,test"></object>
			<embed src="data:application/x-shockwave-flash,test">
			<audio src="data:audio/mp3,test"></audio>
			<video src="data:video/mp4,test"></video>
			<a href="mailto:test@example.com">Email Link</a>
			<a href="javascript:alert('test')">JS Link</a>
		`

		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(htmlContent))
		resp := &navigation.Response{
			Resp:   &http.Response{Request: &http.Request{URL: parsed.URL}},
			Reader: documentReader,
		}

		// Test the main ParseResponse function to ensure all invalid URIs are filtered out
		responseParser := NewResponseParser()
		navigationRequests := responseParser.ParseResponse(resp)
		for _, req := range navigationRequests {
			require.False(t, strings.HasPrefix(req.URL, "data:"),
				"Found data URI in ParseResponse results: %s", req.URL)
			require.False(t, strings.HasPrefix(req.URL, "mailto:"),
				"Found mailto URI in ParseResponse results: %s", req.URL)
			require.False(t, strings.HasPrefix(req.URL, "javascript:"),
				"Found javascript URI in ParseResponse results: %s", req.URL)
		}

		// Ensure we have 0 requests since all should be filtered
		require.Equal(t, 0, len(navigationRequests), "Expected all invalid URIs to be filtered out")
	})
}

// A PNG's pixel bytes contain byte sequences that pageBodyRegex matches -- most
// commonly "./6" -- and the mined string then resolves against the image's own
// URL, so the crawler requests a sibling resource the site never served
// (e.g. /images/products/10.png -> /images/products/6, 404).
//
// katana's extension denylist cannot prevent this: it rejects the ".png" the
// noise came FROM, while the mined path is extensionless and passes.
func TestBodyScrapeEndpointsParser_ContentTypeGate(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/images/products/10.png")

	// Minimal PNG header plus a chunk of bytes containing the "./6" sequence
	// that a real image yields; the regex only needs the literal to be present
	// in the body.
	binaryBody := "\x89PNG\r\n\x1a\n\x00\x10\xff\xfe\"./6\"\x00\x01\x02\x03"

	t.Run("binary body is not scraped", func(t *testing.T) {
		resp := &navigation.Response{
			Resp: &http.Response{
				Request: &http.Request{URL: parsed.URL},
				Header:  http.Header{"Content-Type": []string{"image/png"}},
			},
			Body: binaryBody,
		}
		require.Empty(t, bodyScrapeEndpointsParser(resp), "a binary response body must not be mined for endpoints")
	})

	// No declared type: the BODY decides, not the absence of a header. Binary
	// content is still refused, by its magic bytes.
	t.Run("untyped binary body is not scraped", func(t *testing.T) {
		resp := &navigation.Response{
			Resp: &http.Response{Request: &http.Request{URL: parsed.URL}},
			Body: binaryBody,
		}
		require.Empty(t, bodyScrapeEndpointsParser(resp), "an untyped binary body must not be mined for endpoints")
	})

	// ... and untyped TEXT is still scraped. Servers on embedded devices and
	// appliance interfaces routinely omit Content-Type; skipping those would
	// trade one silent coverage gap for another.
	t.Run("untyped text body is scraped", func(t *testing.T) {
		htmlParsed, _ := urlutil.Parse("https://example.com/index.html")
		resp := &navigation.Response{
			Resp: &http.Response{Request: &http.Request{URL: htmlParsed.URL}},
			Body: `<html><body><a href="/x">y</a><script>var u = "./test/endpoint.php";</script></body></html>`,
		}
		navigationRequests := bodyScrapeEndpointsParser(resp)
		require.NotEmpty(t, navigationRequests, "an untyped HTML body must still be scraped")
		require.Equal(t, "https://example.com/test/endpoint.php", navigationRequests[0].URL, "could not get correct url")
	})

	// application/octet-stream is the generic "I do not know" default, so it
	// gets the same treatment as no header at all: sniff the body.
	t.Run("octet-stream text body is scraped", func(t *testing.T) {
		htmlParsed, _ := urlutil.Parse("https://example.com/app.js")
		resp := &navigation.Response{
			Resp: &http.Response{
				Request: &http.Request{URL: htmlParsed.URL},
				Header:  http.Header{"Content-Type": []string{"application/octet-stream"}},
			},
			Body: `window.location = "./test/endpoint.php";`,
		}
		require.NotEmpty(t, bodyScrapeEndpointsParser(resp), "a mislabelled text body must still be scraped")
	})

	t.Run("octet-stream binary body is not scraped", func(t *testing.T) {
		resp := &navigation.Response{
			Resp: &http.Response{
				Request: &http.Request{URL: parsed.URL},
				Header:  http.Header{"Content-Type": []string{"application/octet-stream"}},
			},
			Body: binaryBody,
		}
		require.Empty(t, bodyScrapeEndpointsParser(resp), "a mislabelled binary body must not be mined for endpoints")
	})

	// SVG is XML text carrying href/xlink:href and possibly a <script>, so it
	// is scraped despite the image/ prefix. Not an accident of the "+xml"
	// match -- pinned here on purpose.
	t.Run("image/svg+xml is scraped", func(t *testing.T) {
		svgParsed, _ := urlutil.Parse("https://example.com/logo.svg")
		resp := &navigation.Response{
			Resp: &http.Response{
				Request: &http.Request{URL: svgParsed.URL},
				Header:  http.Header{"Content-Type": []string{"image/svg+xml"}},
			},
			Body: `<svg xmlns="http://www.w3.org/2000/svg"><a href="./test/endpoint.php"/></svg>`,
		}
		var got []string
		for _, req := range bodyScrapeEndpointsParser(resp) {
			got = append(got, req.URL)
		}
		// The xmlns declaration is mined too, so assert membership rather than
		// position.
		require.Contains(t, got, "https://example.com/test/endpoint.php", "an SVG is XML text and must still be scraped")
	})

	// The parser must keep working for everything it is actually for.
	for _, contentType := range []string{
		"text/html; charset=utf-8",
		"text/plain",
		"application/javascript",
		"application/json",
		"application/xhtml+xml",
	} {
		t.Run(contentType+" is scraped", func(t *testing.T) {
			htmlParsed, _ := urlutil.Parse("https://example.com/index.html")
			resp := &navigation.Response{
				Resp: &http.Response{
					Request: &http.Request{URL: htmlParsed.URL},
					Header:  http.Header{"Content-Type": []string{contentType}},
				},
				Body: `window.location = "./test/endpoint.php";`,
			}
			navigationRequests := bodyScrapeEndpointsParser(resp)
			require.NotEmpty(t, navigationRequests, "a textual body must still be scraped")
			require.Equal(t, "https://example.com/test/endpoint.php", navigationRequests[0].URL, "could not get correct url")
		})
	}

	t.Run("application/jsonfoo is not scraped", func(t *testing.T) {
		resp := &navigation.Response{
			Resp: &http.Response{
				Request: &http.Request{URL: parsed.URL},
				Header:  http.Header{"Content-Type": []string{"application/jsonfoo"}},
			},
			Body: binaryBody,
		}
		require.Empty(t, bodyScrapeEndpointsParser(resp), "a type that only contains application/json as a prefix must not be mined")
	})

	t.Run("octet-stream with +json profile is sniffed", func(t *testing.T) {
		resp := &navigation.Response{
			Resp: &http.Response{
				Request: &http.Request{URL: parsed.URL},
				Header:  http.Header{"Content-Type": []string{`application/octet-stream; profile="+json"`}},
			},
			Body: binaryBody,
		}
		require.Empty(t, bodyScrapeEndpointsParser(resp), "a +json parameter on octet-stream must not force scraping")
	})
}

func TestFormMethodHandling(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/")
	t.Run("dialog method is not submitted", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/dialog.found\" method=\"dialog\"><input type=\"text\" name=\"test1\" value=\"test\"></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Empty(t, navigationRequests, "dialog forms must not produce requests")
	})
	t.Run("invalid method defaults to GET", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/invalid-method.found\" method=\"put\"><input type=\"text\" name=\"test1\" value=\"test\"></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, http.MethodGet, navigationRequests[0].Method, "invalid form methods must default to GET")
		require.Equal(t, "https://security-crawl-maze.app/test/invalid-method.found?test1=test", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("a get form whose field names a destructive action is not submitted", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<form action="/account" method="GET"><input type="hidden" name="action" value="delete"></form>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Empty(t, navigationRequests, "a get form that carries the action in a field must not be submitted")
	})
	t.Run("get with multipart enctype still encodes fields in the query", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/get-multipart.found\" method=\"GET\" enctype=\"multipart/form-data\"><input type=\"text\" name=\"test1\" value=\"test\"></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/get-multipart.found?test1=test", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("formaction honors formmethod and form fields", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"POST\"><input type=\"text\" name=\"test1\" value=\"test\"><button formaction=\"/test/formaction-post.found\" formmethod=\"post\" type=\"submit\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, http.MethodPost, navigationRequests[0].Method, "formmethod must be honored")
		require.Equal(t, "test1=test", navigationRequests[0].Body, "form fields must be submitted")
	})
	t.Run("formaction inherits the form method", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"POST\"><button formaction=\"/test/formaction-inherit.found\" type=\"submit\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, http.MethodPost, navigationRequests[0].Method, "formaction must inherit the form method")
	})
}

func TestFormactionSubmissionDetails(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/")
	t.Run("submit button name and value are included", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"GET\"><input type=\"text\" name=\"a\" value=\"1\"><button formaction=\"/test/btn-value.found\" name=\"op\" value=\"save\" type=\"submit\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/btn-value.found?a=1&op=save", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("empty formmethod defaults to GET", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"POST\"><button formaction=\"/test/empty-formmethod.found\" formmethod=\"\" type=\"submit\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, http.MethodGet, navigationRequests[0].Method, "an empty formmethod is invalid and must default to GET")
	})
	t.Run("formenctype multipart is honored", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"POST\"><input type=\"text\" name=\"a\" value=\"1\"><button formaction=\"/test/multipart.found\" formmethod=\"post\" formenctype=\"multipart/form-data\" type=\"submit\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.True(t, strings.HasPrefix(navigationRequests[0].Headers["Content-Type"], "multipart/form-data; boundary="), "could not get correct content type")
		require.Contains(t, navigationRequests[0].Body, "name=\"a\"", "multipart body must contain the field")
	})
	t.Run("form owner is resolved by literal id", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form id=\"my:weird.id\" method=\"POST\"></form><button form=\"my:weird.id\" formaction=\"/test/literal-id.found\" type=\"submit\">GO</button>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, http.MethodPost, navigationRequests[0].Method, "the form method must be inherited via the literal form id")
	})
}

func TestFormAssociatedControls(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/")
	t.Run("submitter entry is appended without replacing fields", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"GET\"><input type=\"text\" name=\"op\" value=\"x\"><button formaction=\"/test/submitter-append.found\" name=\"op\" value=\"save\" type=\"submit\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/submitter-append.found?op=x&op=save", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("formaction includes controls associated via the form attribute", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<input form=\"f1\" type=\"text\" name=\"ext\" value=\"9\"><form id=\"f1\" method=\"GET\"><button formaction=\"/test/assoc.found\" type=\"submit\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/assoc.found?ext=9", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("form includes controls associated via the form attribute", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<input form=\"f2\" type=\"text\" name=\"ext\" value=\"9\"><form id=\"f2\" action=\"/test/assoc-form.found\" method=\"GET\"></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/assoc-form.found?ext=9", navigationRequests[0].URL, "could not get correct url")
	})
}

func TestFormSubmitterRules(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/")
	t.Run("unactivated submit inputs are excluded from button submissions", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"GET\"><input type=\"text\" name=\"a\" value=\"1\"><input type=\"submit\" name=\"go\" value=\"Go\"><button formaction=\"/test/only-active.found\" type=\"submit\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/only-active.found?a=1", navigationRequests[0].URL, "unactivated submit inputs must not contribute their name/value")
	})
	t.Run("only the default submitter joins form submissions", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/form-default-submitter.found\" method=\"GET\"><input type=\"text\" name=\"a\" value=\"1\"><input type=\"submit\" name=\"go\" value=\"Go\"><input type=\"submit\" name=\"other\" value=\"Other\"></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/form-default-submitter.found?a=1&go=Go", navigationRequests[0].URL, "the default submitter must contribute its name/value, other submitters must not")
	})
	t.Run("a button element of type image is an ordinary submit button", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<form action="/test/button-image.found" method="GET"><input type="text" name="a" value="1"><button type="image" name="go" value="Go">GO</button></form>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/button-image.found?a=1&go=Go", navigationRequests[0].URL, "the button must contribute its name/value")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<form action="/test/form.found" method="GET"><input type="text" name="a" value="1"><button type="image" name="go" value="Go" formaction="/test/button-image-formaction.found">GO</button></form>`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/button-image-formaction.found?a=1&go=Go", navigationRequests[0].URL, "the formaction button must contribute its name/value")
	})
	t.Run("a control in a disabled fieldset is disabled except in its first legend", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<form action="/test/form.found" method="GET"><input type="text" name="a" value="1"><fieldset disabled><button name="go" value="Go" formaction="/test/in-fieldset.found">GO</button></fieldset></form>`))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/in-fieldset.found", navigationRequests[0].URL, "a button in a disabled fieldset is only discovered, never submitted")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<form action="/test/form.found" method="GET"><input type="text" name="a" value="1"><fieldset disabled><legend><button name="go" value="Go" formaction="/test/in-legend.found">GO</button></legend></fieldset></form>`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/in-legend.found?a=1&go=Go", navigationRequests[0].URL, "the first legend of a disabled fieldset is not disabled")

		documentReader, _ = goquery.NewDocumentFromReader(strings.NewReader(`<form action="/test/default-submitter.found" method="GET"><input type="text" name="a" value="1"><fieldset disabled><input type="submit" name="go" value="Go"></fieldset></form>`))
		resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests = bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/default-submitter.found?a=1", navigationRequests[0].URL, "a default submitter in a disabled fieldset adds no name/value")
	})
	t.Run("an empty form attribute means no form owner", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"POST\"><input type=\"text\" name=\"a\" value=\"1\"><button form=\"\" formaction=\"/test/no-owner.found\" type=\"submit\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, http.MethodGet, navigationRequests[0].Method, "an empty form attribute reassociates the button to no form")
		require.Empty(t, navigationRequests[0].Body, "no form fields are submitted without an owner")
	})
}

func TestFormFillGating(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/")
	t.Run("without automatic form fill the formaction is only discovered", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"POST\"><input type=\"text\" name=\"a\" value=\"1\"><button formaction=\"/test/discovery-only.found\" formmethod=\"post\" type=\"submit\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(false, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/discovery-only.found", navigationRequests[0].URL, "could not get correct url")
		require.Equal(t, http.MethodGet, navigationRequests[0].Method, "no submission is simulated without automatic form fill")
		require.Empty(t, navigationRequests[0].Body, "no form fields are submitted without automatic form fill")
	})
	t.Run("a disabled submit button is not activated", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"POST\"><input type=\"text\" name=\"a\" value=\"1\"><button formaction=\"/test/disabled.found\" name=\"op\" value=\"save\" type=\"submit\" disabled>GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/disabled.found", navigationRequests[0].URL, "a disabled button only discovers the formaction url")
		require.Equal(t, http.MethodGet, navigationRequests[0].Method, "a disabled button cannot submit")
		require.Empty(t, navigationRequests[0].Body, "a disabled button contributes no fields")
	})
	t.Run("non-submit button types do not submit", func(t *testing.T) {
		for _, buttonType := range []string{"button", "reset"} {
			documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"POST\"><input type=\"text\" name=\"a\" value=\"1\"><button formaction=\"/test/non-submit.found\" type=\"" + buttonType + "\">GO</button></form>"))
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
			navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
			require.Len(t, navigationRequests, 1)
			require.Equal(t, "https://security-crawl-maze.app/test/non-submit.found", navigationRequests[0].URL, "a type=%s button only discovers the formaction url", buttonType)
			require.Equal(t, http.MethodGet, navigationRequests[0].Method, "a type=%s button cannot submit", buttonType)
			require.Empty(t, navigationRequests[0].Body, "a type=%s button contributes no fields", buttonType)
		}
	})
}

func TestFormDefaultSubmitter(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/")
	t.Run("named submit button joins a POST form submission", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/post-submitter.found\" method=\"POST\"><input type=\"text\" name=\"a\" value=\"1\"><button name=\"submit\" value=\"yes\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "a=1&submit=yes", navigationRequests[0].Body, "the default submitter must contribute its name/value")
	})
	t.Run("default submitter outside the form joins via the form attribute", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form id=\"f3\" action=\"/test/outside-submitter.found\" method=\"GET\"><input type=\"text\" name=\"a\" value=\"1\"></form><button form=\"f3\" name=\"op\" value=\"save\" type=\"submit\">GO</button>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/outside-submitter.found?a=1&op=save", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("a button reassociated to another form is not the default submitter", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/reassociated.found\" method=\"GET\"><input type=\"text\" name=\"a\" value=\"1\"><button form=\"elsewhere\" name=\"op\" value=\"save\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/reassociated.found?a=1", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("a disabled default submitter contributes nothing", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/disabled-submitter.found\" method=\"GET\"><input type=\"text\" name=\"a\" value=\"1\"><input type=\"submit\" name=\"go\" value=\"Go\" disabled></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/disabled-submitter.found?a=1", navigationRequests[0].URL, "could not get correct url")
	})
	t.Run("a default submitter with formaction is left to the formaction parser", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/form-own.found\" method=\"GET\"><input type=\"text\" name=\"q\" value=\"1\"><button name=\"op\" value=\"del\" formaction=\"/test/submitter-own.found\">Delete</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/form-own.found?q=1", navigationRequests[0].URL, "op=del must not reach the form's own action")
		formactionRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, formactionRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/submitter-own.found?q=1&op=del", formactionRequests[0].URL, "the formaction request carries the submitter entry")
	})
	t.Run("a default submitter formmethod overrides the form method", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/formmethod.found\" method=\"GET\"><input type=\"text\" name=\"a\" value=\"1\"><button name=\"op\" value=\"save\" formmethod=\"post\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, http.MethodPost, navigationRequests[0].Method, "formmethod must override the form method")
		require.Equal(t, "https://security-crawl-maze.app/test/formmethod.found", navigationRequests[0].URL, "a POST keeps the fields out of the URL")
		require.Equal(t, "a=1&op=save", navigationRequests[0].Body)
		require.Equal(t, "application/x-www-form-urlencoded", navigationRequests[0].Headers["Content-Type"])
	})
	t.Run("a default submitter formenctype overrides the form enctype", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/formenctype.found\" method=\"POST\"><input type=\"text\" name=\"a\" value=\"1\"><button name=\"op\" value=\"save\" formenctype=\"multipart/form-data\">GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.True(t, strings.HasPrefix(navigationRequests[0].Headers["Content-Type"], "multipart/form-data; boundary="), "formenctype must override the form enctype")
		require.Contains(t, navigationRequests[0].Body, "name=\"op\"")
	})
	t.Run("a default submitter with formmethod dialog submits nothing", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/dialog.found\" method=\"GET\"><input type=\"text\" name=\"a\" value=\"1\"><button formmethod=\"dialog\">Close</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		require.Empty(t, bodyFormTagParser(nil, false)(resp))
	})
	t.Run("a disabled default submitter overrides nothing", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form action=\"/test/disabled-override.found\" method=\"GET\"><input type=\"text\" name=\"a\" value=\"1\"><button name=\"op\" value=\"save\" formmethod=\"post\" disabled>GO</button></form>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, http.MethodGet, navigationRequests[0].Method)
		require.Equal(t, "https://security-crawl-maze.app/test/disabled-override.found?a=1", navigationRequests[0].URL)
	})
	t.Run("a formaction button outside any form is only discovered", func(t *testing.T) {
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<button formaction=\"/test/ownerless.found\" formmethod=\"post\" type=\"submit\">GO</button>"))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/ownerless.found", navigationRequests[0].URL, "could not get correct url")
		require.Equal(t, http.MethodGet, navigationRequests[0].Method, "a button without a form owner cannot submit")
		require.Empty(t, navigationRequests[0].Body, "a button without a form owner contributes no fields")
	})
}

type formDeciderStub struct {
	asked []decider.Question
}

func (s *formDeciderStub) Decide(_ context.Context, q decider.Question) (decider.Answer, error) {
	s.asked = append(s.asked, q)
	return decider.Answer{Choice: "zip"}, nil
}

func TestFormactionUsesFormDecider(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/")
	documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader("<form method=\"GET\"><input type=\"text\" name=\"plz\"><button formaction=\"/test/decider.found\" type=\"submit\">GO</button></form>"))
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
	stub := &formDeciderStub{}
	navigationRequests := bodyButtonFormactionTagParser(true, stub, false)(resp)
	require.Len(t, navigationRequests, 1)
	require.NotEmpty(t, stub.asked, "the form decider must be asked about fields the rules cannot fill")
	require.Equal(t, "https://security-crawl-maze.app/test/decider.found?plz=10001", navigationRequests[0].URL, "could not get correct url")
}

func TestBodyParsersTrimWhitespaceAroundURLs(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/dir/")
	cases := map[string]struct {
		html   string
		parser ResponseParserFunc
		want   string
	}{
		"a":      {`<a href="  /a.html  ">x</a>`, bodyATagParser, "https://example.com/a.html"},
		"link":   {"<link href=\"\n/l.css\n\">", bodyLinkHrefTagParser, "https://example.com/l.css"},
		"script": {`<script src=" /s.js "></script>`, bodyScriptSrcTagParser, "https://example.com/s.js"},
		"iframe": {"<iframe src=\"\t/i.html \"></iframe>", bodyIframeTagParser, "https://example.com/i.html"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(tc.html))
			require.NoError(t, err)
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: doc}
			reqs := tc.parser(resp)
			require.NotEmpty(t, reqs)
			require.Equal(t, tc.want, reqs[0].URL)
		})
	}
}

func TestFormWithEmptyActionSubmitsToDocumentURLNotBase(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/dir/page.html")
	body := `<html><head><base href="https://cdn.example.com/assets/"></head><body><form action=""><input name="q" value="v"></form><form action="go.html"><input name="q" value="v"></form></body></html>`
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(t, err)
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: doc}
	reqs := bodyFormTagParser(nil, false)(resp)
	require.Len(t, reqs, 2)
	require.Equal(t, "https://example.com/dir/page.html?q=v", reqs[0].URL)
	require.Equal(t, "https://cdn.example.com/assets/go.html?q=v", reqs[1].URL)
}

func TestFormWithoutActionSubmitsToDocumentURLNotBase(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/dir/page.html")
	body := `<html><head><base href="https://cdn.example.com/assets/"></head><body><form><input name="q" value="v"></form></body></html>`
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(t, err)
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{}}, Reader: doc}
	parser := &Parser{{bodyParser, bodyFormTagParser(nil, false)}}
	reqs := parser.ParseResponse(resp)
	require.Len(t, reqs, 1)
	require.Equal(t, "https://example.com/dir/page.html?q=v", reqs[0].URL)
}

func TestBodyParsersResolveAgainstBaseHref(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/dir/page.html")
	cases := map[string]struct {
		head string
		link string
		want string
	}{
		"no base":                  {``, "app.js", "https://example.com/dir/app.js"},
		"absolute base":            {`<base href="https://cdn.example.com/assets/">`, "app.js", "https://cdn.example.com/assets/app.js"},
		"absolute base, root link": {`<base href="https://cdn.example.com/assets/">`, "/lib/x.css", "https://cdn.example.com/lib/x.css"},
		"root-relative base":       {`<base href="/assets/">`, "app.js", "https://example.com/assets/app.js"},
		"path-relative base":       {`<base href="assets/">`, "app.js", "https://example.com/dir/assets/app.js"},
		"scheme-relative base":     {`<base href="//cdn.example.com/assets/">`, "app.js", "https://cdn.example.com/assets/app.js"},
		"padded base":              {"<base href=\"\n https://cdn.example.com/a\tssets/ \">", "app.js", "https://cdn.example.com/assets/app.js"},
		"javascript base":          {`<base href="javascript:void(0)">`, "app.js", "https://example.com/dir/app.js"},
		"data base":                {`<base href="data:text/html,x">`, "app.js", "https://example.com/dir/app.js"},
		"mailto base":              {`<base href="mailto:a@b.c">`, "app.js", "https://example.com/dir/app.js"},
		// a browser reads a run of slashes after a scheme as the two that name a
		// host, so this base names the host path; the port-only base below is the
		// one with no host to use
		"base naming a host with extra slashes": {`<base href="https:///path/">`, "app.js", "https://path/app.js"},
		"port-only base":                        {`<base href="https://:443/">`, "app.js", "https://example.com/dir/app.js"},
		"unusable first base":                   {`<base href="javascript:void(0)"><base href="https://cdn.example.com/assets/">`, "app.js", "https://example.com/dir/app.js"},
		"base without href first":               {`<base target="_top"><base href="https://cdn.example.com/assets/">`, "app.js", "https://cdn.example.com/assets/app.js"},
		"template base skipped":                 {`<template><base href="https://inert.example.com/"></template><base href="https://cdn.example.com/assets/">`, "app.js", "https://cdn.example.com/assets/app.js"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(`<html><head>` + tc.head + `</head><body><a href="` + tc.link + `">x</a></body></html>`))
			require.NoError(t, err)
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{}}, Reader: doc}
			reqs := bodyATagParser(resp)
			require.Len(t, reqs, 1)
			require.Equal(t, tc.want, reqs[0].URL)
			require.Equal(t, "https://example.com/dir/page.html", reqs[0].Source)

			var got []string
			for _, req := range NewResponseParser().ParseResponse(resp) {
				if req.Tag == "a" {
					got = append(got, req.URL)
				}
			}
			require.Equal(t, []string{tc.want}, got)
		})
	}
}

func TestHeaderAndBaseTagParsersIgnoreBaseHref(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/dir/page.html")
	body := `<html><head><base href="https://cdn.example.com/assets/"><base href="other/"></head><body><a href="page.html">x</a></body></html>`
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(t, err)
	header := http.Header{}
	header.Set("Link", "<rel.css>; rel=\"preload\"")
	header.Set("Content-Location", "content.html")
	header.Set("Location", "next.html")
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: header}, Reader: doc}

	parser := NewResponseParser()
	parser.InitWithOptions(&Options{})
	got := map[string][]string{}
	for _, req := range parser.ParseResponse(resp) {
		key := req.Tag + "/" + req.Attribute
		got[key] = append(got[key], req.URL)
	}
	require.Equal(t, []string{"https://cdn.example.com/assets/page.html"}, got["a/href"])
	require.Equal(t, []string{"https://example.com/dir/rel.css"}, got["header/link"])
	require.Equal(t, []string{"https://example.com/dir/content.html"}, got["header/content-location"])
	require.Equal(t, []string{"https://example.com/dir/next.html"}, got["header/location"])
	require.Equal(t, []string{"https://cdn.example.com/assets/", "https://example.com/dir/other/"}, got["base/href"])
}

func TestScriptAndStyleResponsesIgnoreBaseHref(t *testing.T) {
	body := `var tpl = '<base href="https://cdn.example.com/assets/"><a href="x.html">';`
	for name, tc := range map[string]struct {
		url         string
		contentType string
	}{
		"js path":                             {"https://example.com/dir/app.js", ""},
		"css path":                            {"https://example.com/dir/app.css", ""},
		"javascript content type":             {"https://example.com/dir/bundle", "application/javascript"},
		"text ecmascript content type":        {"https://example.com/dir/bundle", "text/ecmascript"},
		"application ecmascript content type": {"https://example.com/dir/bundle", "application/ecmascript"},
		"x-javascript content type":           {"https://example.com/dir/bundle", "application/x-javascript"},
		"versioned javascript content type":   {"https://example.com/dir/bundle", "text/javascript1.5"},
		"css content type":                    {"https://example.com/dir/style", "text/css"},
	} {
		t.Run(name, func(t *testing.T) {
			parsed, _ := urlutil.Parse(tc.url)
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
			require.NoError(t, err)
			header := http.Header{}
			if tc.contentType != "" {
				header.Set("Content-Type", tc.contentType)
			}
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: header}, Reader: doc, Body: body}
			var got []string
			for _, req := range NewResponseParser().ParseResponse(resp) {
				if req.Tag == "a" {
					got = append(got, req.URL)
				}
			}
			require.Equal(t, []string{"https://example.com/dir/x.html"}, got)
		})
	}
}

func TestHtmxAndScriptParsersResolveAgainstBaseHref(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/dir/page.html")
	body := `<html><head><base href="https://cdn.example.com/assets/"></head><body><button hx-post="save">x</button><script>var endpoint='/api/list.do';</script></body></html>`
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(t, err)
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{}}, Reader: doc}
	htmx := bodyHtmxAttrParser(resp)
	require.Len(t, htmx, 1)
	require.Equal(t, "https://cdn.example.com/assets/save", htmx[0].URL)
	scripts := scriptContentRegexParser(resp)
	require.NotEmpty(t, scripts)
	require.Equal(t, "https://cdn.example.com/api/list.do", scripts[0].URL)
}

func TestButtonFormactionResolvesAgainstBaseHref(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/dir/page.html")
	for name, automatic := range map[string]bool{"discovery only": false, "automatic form fill": true} {
		t.Run(name, func(t *testing.T) {
			body := `<html><head><base href="https://cdn.example.com/assets/"></head><body><form id="f"><input name="q" value="v"><button form="f" formaction="go.html" type="submit">GO</button></form></body></html>`
			doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
			require.NoError(t, err)
			resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: http.Header{}}, Reader: doc}
			reqs := bodyButtonFormactionTagParser(automatic, nil, false)(resp)
			require.Len(t, reqs, 1)
			require.True(t, strings.HasPrefix(reqs[0].URL, "https://cdn.example.com/assets/go.html"), reqs[0].URL)
		})
	}
}

func TestGetFormReplacesActionQuery(t *testing.T) {
	// A GET form submission replaces the action URL's query with the form
	// data set; it does not merge them (whatwg form submission algorithm).
	parsed, err := urlutil.Parse("https://example.com/dir/")
	require.NoError(t, err)
	documentReader, err := goquery.NewDocumentFromReader(strings.NewReader(`<form action="/search?sort=asc" method="GET"><input type="text" name="q" value="x"></form>`))
	require.NoError(t, err)
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
	navigationRequests := bodyFormTagParser(nil, false)(resp)
	require.Len(t, navigationRequests, 1)
	require.Equal(t, "https://example.com/search?q=x", navigationRequests[0].URL, "GET submission must replace the action query, not merge it")
}

func TestGetFormactionReplacesActionQuery(t *testing.T) {
	parsed, err := urlutil.Parse("https://example.com/dir/")
	require.NoError(t, err)
	documentReader, err := goquery.NewDocumentFromReader(strings.NewReader(`<form method="GET"><input type="text" name="a" value="1"><button formaction="/act?keep=no" type="submit">GO</button></form>`))
	require.NoError(t, err)
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
	navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
	require.Len(t, navigationRequests, 1)
	require.Equal(t, "https://example.com/act?a=1", navigationRequests[0].URL, "a GET formaction submission must replace the formaction query, not merge it")
}

func TestWebSocketURLParser(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/app.js")
	resp := &navigation.Response{
		Resp: &http.Response{Request: &http.Request{URL: parsed.URL}},
		Body: `new WebSocket("wss://example.com/socket"); new WebSocket("ws://" + location.host + "/x");`,
	}
	requests := webSocketURLParser(resp)
	require.Len(t, requests, 1)
	require.Equal(t, "wss://example.com/socket", requests[0].URL)
	require.Equal(t, "websocket", requests[0].Tag)
	require.Equal(t, "url", requests[0].Attribute)
	require.Equal(t, "https://example.com/app.js", requests[0].Source)

	resp.Body = `<html><a href="/page">page</a></html>`
	require.Empty(t, webSocketURLParser(resp))
}

// A WebSocket URL is a URL a script builds, so its query goes out as UTF-8
// rather than in the charset of the page the script was found on.
func TestWebSocketURLParserWritesTheQueryAsUTF8(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/app.js")
	resp := &navigation.Response{
		Resp:    &http.Response{Request: &http.Request{URL: parsed.URL}},
		Body:    `new WebSocket("ws://example.com/ws?q=` + "é" + `");`,
		Charset: "windows-1252",
	}
	requests := webSocketURLParser(resp)
	require.Len(t, requests, 1)
	require.Equal(t, "ws://example.com/ws?q=%C3%A9", requests[0].URL,
		"a URL a script builds is not written in the charset of the page")
}

// A form submission changes state, so a target the destructive gate refuses is
// not built, while the same form is submitted when destructive actions are
// allowed. Both the form parser and the formaction parser build submissions.
func TestFormParsersSkipDestructiveTargets(t *testing.T) {
	page := `<html><body>
		<form action="/account/delete" method="POST"><input type="text" name="confirm" value="yes"></form>
		<form id="profile-form" action="/profile" method="POST"><input type="text" name="name" value="a"></form>
		<button type="submit" formaction="/checkout" form="profile-form">pay</button>
	</body></html>`

	for _, tc := range []struct {
		name             string
		allowDestructive bool
		want             []string
	}{
		{
			name:             "gate on",
			allowDestructive: false,
			want:             []string{"http://example.com/profile"},
		},
		{
			name:             "allow destructive actions",
			allowDestructive: true,
			want:             []string{"http://example.com/account/delete", "http://example.com/profile"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader, err := goquery.NewDocumentFromReader(strings.NewReader(page))
			require.NoError(t, err)
			resp := &navigation.Response{
				Depth:        1,
				RootHostname: "example.com",
				Reader:       reader,
				Resp:         &http.Response{Request: &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com", Path: "/"}}},
			}

			var got []string
			for _, nr := range bodyFormTagParser(nil, tc.allowDestructive)(resp) {
				if nr.Method == http.MethodPost {
					got = append(got, nr.URL)
				}
			}
			require.Equal(t, tc.want, got)

			// the formaction parser builds a submission to the button's own target
			// when the gate allows it, and otherwise only discovers the target as a
			// plain GET, the request a crawl without -aff makes
			var formactionRequests []string
			for _, nr := range bodyButtonFormactionTagParser(true, nil, tc.allowDestructive)(resp) {
				formactionRequests = append(formactionRequests, nr.Method+" "+nr.URL)
			}
			if tc.allowDestructive {
				require.Equal(t, []string{"POST http://example.com/checkout"}, formactionRequests)
			} else {
				require.Equal(t, []string{"GET http://example.com/checkout"}, formactionRequests)
			}
		})
	}
}

// A form declared text/plain is sent as the plain name=value lines a browser
// sends, not as a urlencoded body under a text/plain header.
func TestFormTextPlainBody(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/")
	submit := func(t *testing.T, form string) []*navigation.Request {
		t.Helper()
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(form))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
		return bodyFormTagParser(nil, false)(resp)
	}

	t.Run("entries are written as plain lines", func(t *testing.T) {
		navigationRequests := submit(t, `<form action="/test/text-plain.found" method="POST" enctype="text/plain"><input type="text" name="a" value="1"><input type="text" name="b" value="x y&amp;z"></form>`)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "text/plain", navigationRequests[0].Headers["Content-Type"], "the body must be carried as text/plain")
		require.Equal(t, "a=1\r\nb=x y&z\r\n", navigationRequests[0].Body, "a text/plain body is name=value lines with no escaping")
	})
	t.Run("an embedded line break is written as CRLF", func(t *testing.T) {
		navigationRequests := submit(t, `<form action="/test/text-plain-newline.found" method="POST" enctype="text/plain"><input type="hidden" name="q" value="a&#10;b"></form>`)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "q=a\r\nb\r\n", navigationRequests[0].Body, "a lone line feed in a value is written as CRLF")
	})
	t.Run("the enctype is read without regard to case", func(t *testing.T) {
		navigationRequests := submit(t, `<form action="/test/text-plain-case.found" method="POST" enctype="TEXT/PLAIN"><input type="text" name="a" value="1"></form>`)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "a=1\r\n", navigationRequests[0].Body, "a text/plain enctype in another case is still text/plain")
	})
	t.Run("an unsupported enctype is sent urlencoded", func(t *testing.T) {
		navigationRequests := submit(t, `<form action="/test/bad-enctype.found" method="POST" enctype="application/json"><input type="text" name="q" value="hello"></form>`)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "application/x-www-form-urlencoded", navigationRequests[0].Headers["Content-Type"], "an unsupported enctype falls back to the urlencoded type")
		require.Equal(t, "q=hello", navigationRequests[0].Body, "an unsupported enctype falls back to a urlencoded body")
	})
	t.Run("a GET form with a text/plain enctype still uses the query", func(t *testing.T) {
		navigationRequests := submit(t, `<form action="/test/get-text-plain.found" method="GET" enctype="text/plain"><input type="text" name="a" value="1"></form>`)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "https://security-crawl-maze.app/test/get-text-plain.found?a=1", navigationRequests[0].URL, "a GET submission carries the data set in the query whatever the enctype")
		require.Empty(t, navigationRequests[0].Body, "a GET submission has no body")
	})
	t.Run("a urlencoded form is submitted as before", func(t *testing.T) {
		navigationRequests := submit(t, `<form action="/test/urlencoded.found" method="POST"><input type="text" name="q" value="hello"><input type="checkbox" name="news" value="on" checked></form>`)
		require.Len(t, navigationRequests, 1)
		require.Equal(t, "application/x-www-form-urlencoded", navigationRequests[0].Headers["Content-Type"], "a form without an enctype is urlencoded")
		require.Equal(t, "q=hello&news=on", navigationRequests[0].Body, "a form without an enctype keeps its urlencoded body")
	})
}

// A submit button's formaction carries its own enctype for the body it submits.
func TestFormactionTextPlainBody(t *testing.T) {
	parsed, _ := urlutil.Parse("https://security-crawl-maze.app/")
	documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(`<form method="POST"><input type="text" name="a" value="1"><button formaction="/test/formaction-text-plain.found" formenctype="text/plain" type="submit">GO</button></form>`))
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader}
	navigationRequests := bodyButtonFormactionTagParser(true, nil, false)(resp)
	require.Len(t, navigationRequests, 1)
	require.Equal(t, "text/plain", navigationRequests[0].Headers["Content-Type"], "a formaction submission carries its formenctype")
	require.Equal(t, "a=1\r\n", navigationRequests[0].Body, "a formaction submission writes the body in its formenctype")
}

// A form on a page in another charset writes its data set in that charset, and
// a charset its accept-charset names wins over the charset of the page.
func TestFormSubmissionCharset(t *testing.T) {
	parsed, _ := urlutil.Parse("https://example.com/gbk.html")
	submit := func(t *testing.T, charset, form string) *navigation.Request {
		t.Helper()
		documentReader, _ := goquery.NewDocumentFromReader(strings.NewReader(form))
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: documentReader, Charset: charset}
		navigationRequests := bodyFormTagParser(nil, false)(resp)
		require.Len(t, navigationRequests, 1)
		return navigationRequests[0]
	}

	t.Run("a urlencoded body is written in the page charset", func(t *testing.T) {
		req := submit(t, "gbk", `<form action="/search" method="POST"><input type="text" name="q" value="中文"></form>`)
		require.Equal(t, "q=%D6%D0%CE%C4", req.Body, "the body carries the value in the charset of the page")
	})
	t.Run("accept-charset overrides the page charset", func(t *testing.T) {
		req := submit(t, "gbk", `<form action="/search" method="POST" accept-charset="utf-8"><input type="text" name="q" value="中文"></form>`)
		require.Equal(t, "q=%e4%b8%ad%e6%96%87", req.Body, "accept-charset wins over the charset of the page")
	})
	t.Run("a GET query is written in the page charset", func(t *testing.T) {
		req := submit(t, "gbk", `<form action="/search" method="GET"><input type="text" name="q" value="中文"></form>`)
		require.Equal(t, "https://example.com/search?q=%D6%D0%CE%C4", req.URL, "the query carries the value in the charset of the page")
	})
	t.Run("a multipart field carries the value in that charset", func(t *testing.T) {
		req := submit(t, "gbk", `<form action="/search" method="POST" enctype="multipart/form-data"><input type="text" name="q" value="中文"></form>`)
		require.Contains(t, req.Body, "\xD6\xD0\xCE\xC4", "a multipart field carries the value in the charset of the page")
	})
	t.Run("a text/plain body carries the value in that charset", func(t *testing.T) {
		req := submit(t, "gbk", `<form action="/search" method="POST" enctype="text/plain"><input type="text" name="q" value="中文"></form>`)
		require.Equal(t, "q=\xD6\xD0\xCE\xC4\r\n", req.Body, "a text/plain body carries the value in the charset of the page")
	})
}

// Markup inside <noscript> is text to an HTML parser with scripting on, so
// the fallback links a site serves to browsers without JavaScript are only
// found once it is parsed as HTML.
func TestParseResponseReadsNoscriptMarkup(t *testing.T) {
	const body = `<html><head><base href="https://example.com/app/"><noscript><link rel="stylesheet" href="ns.css"></noscript></head>` +
		`<body><noscript><a href="no-js/catalog">Catalog</a><img src="/pixel.gif"><iframe src="frame"></iframe></noscript>` +
		`<noscript> </noscript><a href="visible">Visible</a></body></html>`
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
	require.NoError(t, err)
	parsed, _ := urlutil.Parse("https://example.com/")
	resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: doc}

	var got []string
	for _, req := range NewResponseParser().ParseResponse(resp) {
		got = append(got, req.URL)
	}
	require.Subset(t, got, []string{
		"https://example.com/app/ns.css",
		"https://example.com/app/no-js/catalog",
		"https://example.com/pixel.gif",
		"https://example.com/app/frame",
		"https://example.com/app/visible",
	}, "noscript links resolve against the page's base like any other")
	visible := 0
	for _, u := range got {
		if u == "https://example.com/app/visible" {
			visible++
		}
	}
	require.Equal(t, 1, visible, "links outside noscript are read once")
	require.Zero(t, doc.Find("noscript a").Length(), "the caller's document is left as parsed")
	require.Equal(t, 3, doc.Find("noscript").Length(), "the caller's document keeps its noscript elements")
	require.Zero(t, doc.Find("[data-katana-noscript]").Length(), "the caller's document has no expanded element")
}

func TestParseResponseNoscriptContexts(t *testing.T) {
	parse := func(t *testing.T, body string) []string {
		t.Helper()
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
		require.NoError(t, err)
		parsed, _ := urlutil.Parse("https://example.com/")
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}}, Reader: doc}
		var got []string
		for _, req := range NewResponseParser().ParseResponse(resp) {
			got = append(got, req.URL)
		}
		return got
	}
	t.Run("body elements in a head noscript are read", func(t *testing.T) {
		got := parse(t, `<html><head><noscript><img src="/pixel.gif"><a href="/fallback">x</a></noscript></head><body></body></html>`)
		require.Subset(t, got, []string{"https://example.com/pixel.gif", "https://example.com/fallback"})
	})
	t.Run("elements already inside a foreign noscript are kept", func(t *testing.T) {
		require.Contains(t, parse(t, `<body><svg><noscript><a href="/svg-ns">Catalog</a></noscript></svg></body>`), "https://example.com/svg-ns")
		require.Contains(t, parse(t, `<body><math><noscript><a href="/m">go</a></noscript></math></body>`), "https://example.com/m")
	})
	t.Run("a page without noscript markup is not copied", func(t *testing.T) {
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(`<body><noscript> </noscript><a href="/a">a</a></body>`))
		require.NoError(t, err)
		require.Same(t, doc, withNoscriptContent(doc))
	})
}

func TestParseResponseNoscriptFormsAndScripts(t *testing.T) {
	parse := func(t *testing.T, body, path, contentType string) []string {
		t.Helper()
		doc, err := goquery.NewDocumentFromReader(strings.NewReader(body))
		require.NoError(t, err)
		parsed, _ := urlutil.Parse("https://example.com" + path)
		header := http.Header{}
		header.Set("Content-Type", contentType)
		resp := &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: parsed.URL}, Header: header}, Reader: doc}
		var got []string
		reqs := NewResponseParser().ParseResponse(resp)
		// the forms are read with automatic form fill, as the engines do
		withBase := withDocumentBase(resp)
		reqs = append(reqs, bodyFormTagParser(nil, false)(withBase)...)
		reqs = append(reqs, bodyButtonFormactionTagParser(true, nil, false)(withBase)...)
		for _, req := range reqs {
			got = append(got, req.Method+" "+req.URL)
		}
		return got
	}

	t.Run("controls read out of a noscript do not change the form around it", func(t *testing.T) {
		got := parse(t, `<form action=/search><input type=hidden name=js value=1><noscript><input type=hidden name=js value=0><button name=op value=nojs formmethod=post>Go</button></noscript><button name=op value=search>Search</button></form>`, "/", "text/html")
		require.Contains(t, got, "GET https://example.com/search?js=1&op=search")
		for _, r := range got {
			require.NotContains(t, r, "js=0", "a control of the noscript is not in the data set")
			require.False(t, strings.HasPrefix(r, "POST https://example.com/search"), "the noscript button does not set the method: %v", got)
		}
	})
	t.Run("links and whole forms in a noscript are still found", func(t *testing.T) {
		got := parse(t, `<noscript><a href="/ns-link">x</a><form action="/ns-form"><input type=text name=q value=1><button>Go</button></form></noscript>`, "/", "text/html")
		require.Contains(t, got, "GET https://example.com/ns-link")
		found := false
		for _, r := range got {
			found = found || strings.HasPrefix(r, "GET https://example.com/ns-form")
		}
		require.True(t, found, "got %v", got)
	})
	t.Run("a script or stylesheet is not read for noscript markup", func(t *testing.T) {
		body := `<noscript><a href="/never">x</a></noscript>`
		require.Contains(t, parse(t, body, "/", "text/html"), "GET https://example.com/never")
		require.NotContains(t, parse(t, body, "/app.js", "application/javascript"), "GET https://example.com/never")
		require.NotContains(t, parse(t, body, "/site.css", "text/css"), "GET https://example.com/never")
	})
}

func TestWithNoscriptContentKeepsMarkupItCannotParse(t *testing.T) {
	deep := "<body><noscript>" + strings.Repeat("<div>", 600) + "</noscript><noscript><a href=\"/shallow\">s</a></noscript></body>"
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(deep))
	require.NoError(t, err)
	var expanded *goquery.Document
	require.NotPanics(t, func() { expanded = withNoscriptContent(doc) })
	require.Equal(t, 1, expanded.Find("noscript").Length(), "markup nested past the parser limit stays text")
	require.Equal(t, 1, expanded.Find(`a[href="/shallow"]`).Length())
}

// The destructive gate reads the URL that is submitted before the page's
// charset is applied to it: the detector reads UTF-8, and a legacy-charset page
// would hand it bytes it cannot decode, so a hidden action=削除 would pass.
func TestAGetFormOnALegacyCharsetPageKeepsItsDestructiveGate(t *testing.T) {
	page := `<html><body>
	<form action="/account" method="GET"><input type="hidden" name="action" value="削除"></form>
	</body></html>`

	reader, err := goquery.NewDocumentFromReader(strings.NewReader(page))
	require.NoError(t, err)
	resp := &navigation.Response{
		Depth:        1,
		RootHostname: "example.com",
		Reader:       reader,
		Charset:      "shift_jis",
		Resp:         &http.Response{Request: &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com", Path: "/"}}},
	}

	require.Empty(t, bodyFormTagParser(nil, false)(resp), "the delete form was submitted on a shift_jis page")
}

// A GET submission replaces the action's query with the form's fields, so an
// action query the submission discards says nothing about it: the harmless form
// is still submitted, and a hidden field that carries the action is not.
func TestAGetFormIsGatedOnWhatItSubmits(t *testing.T) {
	page := `<html><body>
	<form action="/logs?action=delete" method="GET"><input name="q" value="x"></form>
	<form method="GET"><input type="hidden" name="action" value="delete"><button formaction="/account">Go</button></form>
	</body></html>`

	reader, err := goquery.NewDocumentFromReader(strings.NewReader(page))
	require.NoError(t, err)
	resp := &navigation.Response{
		Depth:        1,
		RootHostname: "example.com",
		Reader:       reader,
		Resp:         &http.Response{Request: &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com", Path: "/"}}},
	}

	var submitted []string
	for _, nr := range bodyFormTagParser(nil, false)(resp) {
		submitted = append(submitted, nr.Method+" "+nr.URL)
	}
	require.Equal(t, []string{"GET http://example.com/logs?q=x"}, submitted)

	// the button's formaction carries no action of its own, and the hidden field
	// would: it is discovered as a URL rather than submitted
	var formaction []string
	for _, nr := range bodyButtonFormactionTagParser(true, nil, false)(resp) {
		formaction = append(formaction, nr.Method+" "+nr.URL)
	}
	require.Equal(t, []string{"GET http://example.com/account"}, formaction)
}

// A POST submission carries its fields in the body, so the destructive gate
// reads them across all form encodings and before charset conversion, matching
// GET submissions. A refused formaction still discovers its target as a plain GET.
func TestAPostFormIsGatedOnItsFields(t *testing.T) {
	makeResp := func(t *testing.T, page, charset string) *navigation.Response {
		t.Helper()
		reader, err := goquery.NewDocumentFromReader(strings.NewReader(page))
		require.NoError(t, err)
		return &navigation.Response{
			Depth:        1,
			RootHostname: "example.com",
			Reader:       reader,
			Charset:      charset,
			Resp:         &http.Response{Request: &http.Request{URL: &url.URL{Scheme: "http", Host: "example.com", Path: "/"}}},
		}
	}

	t.Run("form parser skips destructive POST fields across encodings and keeps benign ones", func(t *testing.T) {
		page := `<html><body>
			<form action="/post-hidden" method="POST"><input type="hidden" name="action" value="delete"></form>
			<form action="/post-button" method="POST"><button type="submit" name="action" value="delete">Go</button></form>
			<form action="/post-multipart" method="POST" enctype="multipart/form-data"><input type="hidden" name="action" value="delete"></form>
			<form action="/post-textplain" method="POST" enctype="text/plain"><input type="hidden" name="action" value="delete"></form>
			<form action="/post-url-amp" method="POST"><input type="text" name="q" value="a&amp;action=delete"></form>
			<form action="/post-url-plus" method="POST"><input type="hidden" name="action" value="cancel+order"></form>
			<form action="/post-url-pct" method="POST"><input type="hidden" name="action" value="%64elete"></form>
			<form action="/post-benign" method="POST"><input type="hidden" name="action" value="update"></form>
			<form action="/post-url-hash" method="POST"><input type="text" name="q" value="x#action=delete"></form>
			<form action="/post-url-literal-pct" method="POST"><input type="text" name="q" value="100%"></form>
			<form action="/post-mp-amp" method="POST" enctype="multipart/form-data"><input type="text" name="q" value="a&amp;action=delete"></form>
			<form action="/post-txt-amp" method="POST" enctype="text/plain"><input type="text" name="q" value="a&amp;action=delete"></form>
		</body></html>`

		resp := makeResp(t, page, "")
		var gated []string
		for _, nr := range bodyFormTagParser(nil, false)(resp) {
			gated = append(gated, nr.Method+" "+nr.URL)
		}
		require.Equal(t, []string{
			"POST http://example.com/post-benign",
			"POST http://example.com/post-url-hash",
			"POST http://example.com/post-url-literal-pct",
			"POST http://example.com/post-mp-amp",
			"POST http://example.com/post-txt-amp",
		}, gated)

		var allowed []string
		for _, nr := range bodyFormTagParser(nil, true)(resp) {
			allowed = append(allowed, nr.Method+" "+nr.URL)
		}
		require.Equal(t, []string{
			"POST http://example.com/post-hidden",
			"POST http://example.com/post-button",
			"POST http://example.com/post-multipart",
			"POST http://example.com/post-textplain",
			"POST http://example.com/post-url-amp",
			"POST http://example.com/post-url-plus",
			"POST http://example.com/post-url-pct",
			"POST http://example.com/post-benign",
			"POST http://example.com/post-url-hash",
			"POST http://example.com/post-url-literal-pct",
			"POST http://example.com/post-mp-amp",
			"POST http://example.com/post-txt-amp",
		}, allowed)
	})

	t.Run("legacy charset POST forms are gated before charset conversion", func(t *testing.T) {
		page := `<html><body>
			<form action="/sjis-url" method="POST"><input type="hidden" name="action" value="削除"></form>
			<form action="/sjis-mp" method="POST" enctype="multipart/form-data"><input type="hidden" name="action" value="削除"></form>
			<form action="/sjis-txt" method="POST" enctype="text/plain"><input type="hidden" name="action" value="削除"></form>
		</body></html>`

		resp := makeResp(t, page, "shift_jis")
		require.Empty(t, bodyFormTagParser(nil, false)(resp))
	})

	t.Run("formaction POST falls back to plain GET when fields are destructive", func(t *testing.T) {
		page := `<html><body>
			<form method="POST">
				<input type="hidden" name="action" value="delete">
				<button type="submit" formaction="/fa-hidden">Go</button>
				<button type="submit" formaction="/fa-multipart" formenctype="multipart/form-data">Go</button>
				<button type="submit" formaction="/fa-textplain" formenctype="text/plain">Go</button>
			</form>
			<form method="GET">
				<input type="hidden" name="id" value="1">
				<button type="submit" formaction="/fa-btn" formmethod="post" name="action" value="delete">Go</button>
			</form>
			<form method="POST">
				<input type="hidden" name="action" value="update">
				<button type="submit" formaction="/fa-benign">Go</button>
			</form>
		</body></html>`

		resp := makeResp(t, page, "")
		var gated []string
		for _, nr := range bodyButtonFormactionTagParser(true, nil, false)(resp) {
			gated = append(gated, nr.Method+" "+nr.URL)
			if nr.Method == http.MethodGet {
				require.Empty(t, nr.Body)
			}
		}
		require.Equal(t, []string{
			"GET http://example.com/fa-hidden",
			"GET http://example.com/fa-multipart",
			"GET http://example.com/fa-textplain",
			"GET http://example.com/fa-btn",
			"POST http://example.com/fa-benign",
		}, gated)

		var allowed []string
		for _, nr := range bodyButtonFormactionTagParser(true, nil, true)(resp) {
			allowed = append(allowed, nr.Method+" "+nr.URL)
		}
		require.Equal(t, []string{
			"POST http://example.com/fa-hidden",
			"POST http://example.com/fa-multipart",
			"POST http://example.com/fa-textplain",
			"POST http://example.com/fa-btn",
			"POST http://example.com/fa-benign",
		}, allowed)
	})
}
