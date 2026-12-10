package files

import (
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// buildGitIndex writes a .git/index of the given version listing paths, in
// the on-disk layout git uses: 62 bytes of stat data, hash and flags per
// entry, then the path, NUL padded to 8 bytes in v2 and v3 and prefix
// compressed in v4. extended sets the v3 extended flag on every entry.
func buildGitIndex(version uint32, extended bool, paths ...string) []byte {
	out := []byte("DIRC")
	out = binary.BigEndian.AppendUint32(out, version)
	out = binary.BigEndian.AppendUint32(out, uint32(len(paths)))
	prev := ""
	for _, path := range paths {
		start := len(out)
		out = append(out, make([]byte, 60)...)
		flags := uint16(len(path))
		if extended {
			flags |= 0x4000
		}
		out = binary.BigEndian.AppendUint16(out, flags)
		if extended {
			out = append(out, 0, 0)
		}
		if version == 4 {
			common := 0
			for common < len(prev) && common < len(path) && prev[common] == path[common] {
				common++
			}
			out = appendGitVarint(out, uint64(len(prev)-common))
			out = append(out, path[common:]...)
			out = append(out, 0)
			prev = path
			continue
		}
		out = append(out, path...)
		size := (len(out) - start + 8) &^ 7
		out = append(out, make([]byte, start+size-len(out))...)
	}
	return out
}

func appendGitVarint(out []byte, value uint64) []byte {
	buf := []byte{byte(value & 127)}
	for value >>= 7; value > 0; value >>= 7 {
		value--
		buf = append([]byte{byte(128 | (value & 127))}, buf...)
	}
	return append(out, buf...)
}

func TestParseGitIndex(t *testing.T) {
	longPath := "assets/" + strings.Repeat("a", 300) + ".js"
	paths := []string{"README.md", "src/app.js", "src/app.test.js", "web/admin/index.php"}
	testCases := []struct {
		name     string
		data     []byte
		expected []string
	}{
		{"version 2", buildGitIndex(2, false, paths...), paths},
		{"version 3 extended entries", buildGitIndex(3, true, paths...), paths},
		{"version 4 prefix compressed", buildGitIndex(4, false, paths...), paths},
		{"version 4 multi-byte strip length", buildGitIndex(4, false, longPath, "z.txt"), []string{longPath, "z.txt"}},
		{"not an index", []byte("<html>not found</html>"), nil},
		{"unknown version", buildGitIndex(9, false, paths...), nil},
		{"cut short keeps whole entries", buildGitIndex(2, false, paths...)[:12+72+80+40], paths[:2]},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.expected, parseGitIndex(tc.data))
		})
	}
}

func TestGitIndexPath(t *testing.T) {
	testCases := []struct {
		path     string
		expected string
	}{
		{"src/app.js", "/src/app.js"},
		{"docs/my file#1.md", "/docs/my%20file%231.md"},
		{"/evil.example.com/x", ""},
		{"a//b", ""},
		{"../secret", ""},
		{"a/./b", ""},
		{"", ""},
	}
	for _, tc := range testCases {
		require.Equal(t, tc.expected, gitIndexPath(tc.path), tc.path)
	}
}

func TestGitIndexCrawlerVisit(t *testing.T) {
	index := buildGitIndex(2, false, "index.php", "config/db.yml", "../outside")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/index" {
			_, _ = w.Write(index)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	crawler := &gitIndexCrawler{httpclient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)}
	navigationRequests, err := crawler.Visit(context.Background(), server.URL+"/app/?a=1")
	require.NoError(t, err)

	var got []string
	for _, req := range navigationRequests {
		got = append(got, req.URL)
		require.Equal(t, "file", req.Tag)
		require.Equal(t, "gitindex", req.Attribute)
	}
	require.Equal(t, []string{server.URL + "/index.php", server.URL + "/config/db.yml"}, got)
}

func TestGitIndexCrawlerVisitSkipsMissingIndex(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>soft 404</html>"))
	}))
	defer server.Close()

	crawler := &gitIndexCrawler{httpclient: retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle)}
	navigationRequests, err := crawler.Visit(context.Background(), server.URL)
	require.NoError(t, err)
	require.Empty(t, navigationRequests)
}

func TestKnownFilesAllReadsGitIndexWithoutSitemap(t *testing.T) {
	index := buildGitIndex(2, false, "admin/login.php")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/index" {
			_, _ = w.Write(index)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	knownFiles := New(retryablehttp.NewClient(retryablehttp.DefaultOptionsSingle), "all")
	navigationRequests, _ := knownFiles.RequestWithContext(context.Background(), server.URL)

	var got []string
	for _, req := range navigationRequests {
		got = append(got, req.URL)
	}
	require.Equal(t, []string{server.URL + "/admin/login.php"}, got)
}

func TestParseGitIndexCapsPathLengthAndRejectsMisalignedFlags(t *testing.T) {
	// v4 index with a path exceeding maxGitIndexPathLen must stop cleanly
	longPath := strings.Repeat("a", 5000)
	require.Empty(t, parseGitIndex(buildGitIndex(4, false, longPath)))

	// Entry whose flags length does not match actual path length (e.g. SHA-256 index) is rejected
	bad := buildGitIndex(2, false, "index.php")
	binary.BigEndian.PutUint16(bad[12+60:12+62], 3) // wrong length
	require.Empty(t, parseGitIndex(bad))
}

func TestGitIndexCrawlerTransportErrorDoesNotAbortSitemap(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.git/index":
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
		case "/sitemap.xml":
			_, _ = w.Write([]byte(`<urlset><url><loc>` + "http://" + r.Host + `/from-sitemap</loc></url></urlset>`))
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()

	opts := retryablehttp.DefaultOptionsSingle
	opts.RetryMax = 0
	knownFiles := New(retryablehttp.NewClient(opts), "all")
	navigationRequests, err := knownFiles.RequestWithContext(context.Background(), server.URL)
	require.NoError(t, err)
	var got []string
	for _, req := range navigationRequests {
		got = append(got, req.URL)
	}
	require.Contains(t, got, server.URL+"/from-sitemap")
}
