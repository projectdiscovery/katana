package files

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/retryablehttp-go"
	"github.com/stretchr/testify/require"
)

// robots.txt, .git/index and .DS_Store live at the root of the origin, whatever path or query the seed
// URL has. sitemap.xml is requested at the root and, when the seed has a path,
// under that path too.
func TestKnownFilesAreRequestedAtTheOriginRoot(t *testing.T) {
	cases := map[string][]string{
		// robots.txt, .git/index, .DS_Store, the well-known files and llms.txt are
		// only at the root; sitemap.xml is also tried under the seed path,
		// without the query or fragment
		"/app/":          {"/robots.txt", "/.git/index", "/.DS_Store", "/sitemap.xml", "/app/sitemap.xml"},
		"/app/page.html": {"/robots.txt", "/.git/index", "/.DS_Store", "/sitemap.xml", "/app/page.html/sitemap.xml"},
		"/?a=1":          {"/robots.txt", "/.git/index", "/.DS_Store", "/sitemap.xml"},
		"":               {"/robots.txt", "/.git/index", "/.DS_Store", "/sitemap.xml"},
		"/app?x=1#top":   {"/robots.txt", "/.git/index", "/.DS_Store", "/sitemap.xml", "/app/sitemap.xml"},
	}
	for seedPath := range cases {
		for _, name := range wellKnownFiles {
			cases[seedPath] = append(cases[seedPath], "/.well-known/"+name)
		}
		cases[seedPath] = append(cases[seedPath], "/llms.txt")
	}
	for seedPath, want := range cases {
		var mu sync.Mutex
		var paths []string
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			paths = append(paths, r.URL.RequestURI())
			mu.Unlock()
			http.NotFound(w, r)
		}))
		client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
		_, _ = New(client, "robotstxt,sitemapxml").RequestWithContext(context.Background(), ts.URL+seedPath)
		ts.Close()
		require.ElementsMatch(t, want, paths, "seed %s", seedPath)
	}
}

// A sitemap under the seed path is read, and one at the root is still read.
func TestSitemapUnderSeedPathIsCrawled(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sitemap.xml":
			_, _ = w.Write([]byte(`<urlset><url><loc>http://example.test/root-page</loc></url></urlset>`))
		case "/app/sitemap.xml":
			_, _ = w.Write([]byte(`<urlset><url><loc>http://example.test/app/app-page</loc></url></urlset>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	got, err := New(client, "sitemapxml").RequestWithContext(context.Background(), ts.URL+"/app/?a=1")
	require.NoError(t, err)
	var urls []string
	for _, r := range got {
		urls = append(urls, r.URL)
	}
	require.ElementsMatch(t, []string{"http://example.test/root-page", "http://example.test/app/app-page"}, urls)
}

// Credentials in the seed URL still authenticate the known-file requests.
func TestKnownFilesKeepSeedCredentials(t *testing.T) {
	var mu sync.Mutex
	got := map[string]string{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got[r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		http.NotFound(w, r)
	}))
	defer ts.Close()
	seed := "http://user:pass@" + strings.TrimPrefix(ts.URL, "http://") + "/app/"
	client := retryablehttp.NewWithHTTPClient(&http.Client{Timeout: 30 * time.Second}, retryablehttp.DefaultOptionsSpraying)
	_, _ = New(client, "robotstxt,sitemapxml").RequestWithContext(context.Background(), seed)
	const basic = "Basic dXNlcjpwYXNz" // user:pass
	for _, path := range []string{"/robots.txt", "/sitemap.xml", "/app/sitemap.xml"} {
		require.Equal(t, basic, got[path], "Authorization sent for %s", path)
	}
}
