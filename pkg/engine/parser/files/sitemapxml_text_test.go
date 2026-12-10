package files

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func textSitemapLocs(t *testing.T, body []byte) []string {
	t.Helper()
	sitemap, err := parseReader(bytes.NewReader(body))
	require.NoError(t, err)
	var locs []string
	for _, u := range sitemap.URLs {
		locs = append(locs, u.Loc)
	}
	return locs
}

func TestTextSitemapKeepsURLsBeforeOverlongLine(t *testing.T) {
	body := "http://a.test/one\n" + strings.Repeat("x", 2<<20) + "\nhttp://a.test/two\n"
	require.Equal(t, []string{"http://a.test/one", "http://a.test/two"}, textSitemapLocs(t, []byte(body)))
}

func TestTextSitemapSchemeIsCaseInsensitive(t *testing.T) {
	body := "HTTP://a.test/one\nHttps://a.test/two\nftp://a.test/three\n"
	require.Equal(t, []string{"HTTP://a.test/one", "Https://a.test/two"}, textSitemapLocs(t, []byte(body)))
}

func TestTextSitemapDropsLineCutByTheSizeCap(t *testing.T) {
	line := "http://a.test/page\n"
	body := strings.Repeat(line, maxSitemapSize/len(line)+10)
	locs := textSitemapLocs(t, []byte(body))
	require.NotEmpty(t, locs)
	for _, loc := range locs {
		require.Equal(t, "http://a.test/page", loc)
	}
}

// failingReader serves data, then fails like a connection that drops mid body.
type failingReader struct {
	data []byte
}

func (f *failingReader) Read(p []byte) (int, error) {
	if len(f.data) == 0 {
		return 0, errors.New("connection reset")
	}
	n := copy(p, f.data)
	f.data = f.data[n:]
	return n, nil
}

func TestTextSitemapKeepsCompletedURLsAfterReadFailure(t *testing.T) {
	// the last line was cut by the failure, so it is not a URL of the file
	sitemap, err := parseReader(&failingReader{data: []byte("http://a.test/one\nhttp://a.test/two\nhttp://a.test/thr")})
	require.NoError(t, err)
	require.Len(t, sitemap.URLs, 2)
	require.Equal(t, "http://a.test/two", sitemap.URLs[1].Loc)
}

func TestTextSitemapKeepsFinalLineWithoutNewlineAtEOF(t *testing.T) {
	require.Equal(t, []string{"http://a.test/one", "http://a.test/two"}, textSitemapLocs(t, []byte("http://a.test/one\nhttp://a.test/two")))
}

func TestTextSitemapKeepsFinalURLEndingExactlyAtTheCap(t *testing.T) {
	const last = "http://a.test/last"
	line := "http://a.test/page\n"
	prefix := strings.Repeat(line, (maxSitemapSize-len(last))/len(line))
	// pad with a comment line so the body is exactly the cap
	pad := maxSitemapSize - len(prefix) - len(last)
	body := prefix + strings.Repeat("#", pad-1) + "\n" + last
	require.Len(t, body, maxSitemapSize)
	locs := textSitemapLocs(t, []byte(body))
	require.Equal(t, last, locs[len(locs)-1])

	// one more byte means the last line is only part of a URL
	locs = textSitemapLocs(t, []byte(body+"x"))
	require.Equal(t, "http://a.test/page", locs[len(locs)-1])
}
