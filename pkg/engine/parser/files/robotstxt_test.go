package files

import (
	"net/http"

	"strings"
	"testing"

	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

func TestRobotsTxtParseReader(t *testing.T) {
	requests := []string{}
	crawler := &robotsTxtCrawler{}

	content := `User-agent: *
Disallow: /test/misc/known-files/robots.txt.found

User-agent: *
Disallow: /test/includes/

# User-agent: Googlebot
# Allow: /random/

Sitemap: https://example.com/sitemap.xml`
	parsed, err := urlutil.Parse("http://localhost/robots.txt")
	require.Nil(t, err)
	navigationRequests, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}})
	require.Nil(t, err)

	for _, navReq := range navigationRequests {
		requests = append(requests, navReq.URL)
	}
	require.ElementsMatch(t, requests, []string{
		"http://localhost/test/includes/",
		"http://localhost/test/misc/known-files/robots.txt.found",
	}, "could not get correct elements")
}

// The whitespace after the colon is optional in robots.txt: "Disallow:/path"
// is a valid directive and must not be skipped.
func TestRobotsTxtParseReaderOptionalSpace(t *testing.T) {
	crawler := &robotsTxtCrawler{}

	content := `User-agent: *
Disallow:/test/no-space.found
Allow:	/test/tab-indented.found
Disallow: /with-space.found
` + "Disallow:\nDisallow: \nAllow:\t"

	parsed, err := urlutil.Parse("http://localhost/robots.txt")
	require.Nil(t, err)
	navigationRequests, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}})
	require.Nil(t, err)

	requests := []string{}
	for _, navReq := range navigationRequests {
		requests = append(requests, navReq.URL)
	}
	require.ElementsMatch(t, requests, []string{
		"http://localhost/test/no-space.found",
		"http://localhost/test/tab-indented.found",
		"http://localhost/with-space.found",
	}, "could not get correct elements")
}

func TestRobotsTxtRootHostname(t *testing.T) {
	crawler := &robotsTxtCrawler{}

	content := `User-agent: *
Disallow: /from-robots
`
	parsed, err := urlutil.Parse("http://localhost/robots.txt")
	require.Nil(t, err)
	navigationRequests, err := crawler.parseReader(strings.NewReader(content), &http.Response{Request: &http.Request{URL: parsed.URL}})
	require.Nil(t, err)
	require.NotEmpty(t, navigationRequests)
	for _, navReq := range navigationRequests {
		require.Equal(t, "localhost", navReq.RootHostname, "known-files requests keep the target host so scope checks pass")
	}
}
