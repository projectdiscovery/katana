package files

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// normalizing before the cut can shrink an over-cap body to the cap and keep a
// partial last directive, so the cut must apply to the raw bytes
func TestRobotsTxtCapAppliesToRawBytes(t *testing.T) {
	for name, prefix := range map[string]string{
		"crlf": "# c\r\n",
		"bom":  "\xef\xbb\xbf# c\n",
	} {
		t.Run(name, func(t *testing.T) {
			// the first maxRobotsSize+1 bytes end inside "Disallow: /abcdef"
			const head = "Disallow: /ab"
			body := []byte(prefix)
			body = append(body, bytes.Repeat([]byte("#"), maxRobotsSize+1-len(body)-len(head)-1)...)
			body = append(body, '\n')
			body = append(body, "Disallow: /abcdef\n"...)
			body = append(body, bytes.Repeat([]byte("#"), 100)...)

			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/robots.txt" {
					_, _ = w.Write(body)
					return
				}
				http.NotFound(w, r)
			}))
			defer ts.Close()
			client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
			got, err := New(client, "robotstxt").RequestWithContext(context.Background(), ts.URL)
			require.NoError(t, err)
			for _, r := range got {
				require.NotEqual(t, ts.URL+"/ab", r.URL, "a directive cut by the size cap must not be reported")
			}
		})
	}
}

func TestRobotsTxtCutAtLoneCR(t *testing.T) {
	body := append([]byte("Disallow: /one\rDisallow: /two\r"), bytes.Repeat([]byte("x"), maxRobotsSize)...)
	cut := normalizeRobotsText(dropCutLine(body, maxRobotsSize))
	require.Equal(t, "Disallow: /one\nDisallow: /two\n", string(cut))
}
