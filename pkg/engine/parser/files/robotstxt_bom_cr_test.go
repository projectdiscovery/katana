package files

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// A byte order mark and lone CR line endings are legal in a robots.txt file
// (RFC 9309). The BOM must not hide the first directive and CR must end a line.
func TestRobotsTxtByteOrderMarkAndLoneCR(t *testing.T) {
	bodies := map[string]string{
		"byte order mark": "\ufeffDisallow: /one\nDisallow: /two\n",
		"lone CR":         "Disallow: /one\rDisallow: /two\r",
		"CRLF":            "Disallow: /one\r\nDisallow: /two\r\n",
		"BOM and CR":      "\ufeffDisallow: /one\rDisallow: /two",
	}
	for name, body := range bodies {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/robots.txt" {
				_, _ = w.Write([]byte(body))
				return
			}
			http.NotFound(w, r)
		}))
		client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
		got, err := New(client, "robotstxt").RequestWithContext(context.Background(), ts.URL)
		ts.Close()
		require.NoError(t, err, name)
		var urls []string
		for _, r := range got {
			urls = append(urls, r.URL)
		}
		require.ElementsMatch(t, []string{ts.URL + "/one", ts.URL + "/two"}, urls, name)
	}
}

func TestNormalizeRobotsTextSitemapDirectives(t *testing.T) {
	const sm = "http://a.test/s.xml"
	body := normalizeRobotsText([]byte("\xef\xbb\xbfSitemap: " + sm + "\rSitemap: " + sm + "2\r"))
	require.Equal(t, []string{sm, sm + "2"}, parseSitemapDirectives(body))
}
