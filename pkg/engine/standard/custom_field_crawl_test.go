package standard

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

func writeDefaultEmailFieldConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "field-config.yaml")
	content := `- name: email
  type: regex
  part: response
  regex:
    - '([a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+\.[a-zA-Z0-9_-]+)'
`
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	return path
}

func TestPlainCrawlDoesNotDuplicateURLOnEmailBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<html><body>Contact us at support@example.com</body></html>`)
	}))
	t.Cleanup(srv.Close)

	fieldConfig := writeDefaultEmailFieldConfig(t)

	runCrawl := func(t *testing.T, mutate func(*types.Options)) (string, string) {
		t.Helper()
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.txt")
		storeDir := filepath.Join(dir, "fields")
		opts := &types.Options{
			MaxDepth:      2,
			FieldScope:    "rdn",
			FieldConfig:   fieldConfig,
			OutputFile:    outPath,
			StoreFieldDir: storeDir,
			BodyReadSize:  math.MaxInt,
			Timeout:       2,
			Retries:       1,
			Concurrency:   1,
			Parallelism:   1,
			RateLimit:     150,
			Strategy:      "breadth-first",
			Silent:        true,
		}
		if mutate != nil {
			mutate(opts)
		}
		crawlerOpts, err := types.NewCrawlerOptions(opts)
		require.NoError(t, err)
		t.Cleanup(func() { _ = crawlerOpts.Close() })
		crawler, err := New(crawlerOpts)
		require.NoError(t, err)
		t.Cleanup(func() { _ = crawler.Close() })

		require.NoError(t, crawler.Crawl(srv.URL))
		require.NoError(t, crawlerOpts.OutputWriter.Close())

		data, err := os.ReadFile(outPath)
		require.NoError(t, err)
		return strings.TrimSpace(string(data)), storeDir
	}

	t.Run("plain crawl prints URL once even with email in body", func(t *testing.T) {
		out, _ := runCrawl(t, nil)
		require.Equal(t, srv.URL, out)
	})

	t.Run("explicit -field email extracts custom field", func(t *testing.T) {
		out, _ := runCrawl(t, func(o *types.Options) {
			o.Fields = "email"
		})
		require.Equal(t, "support@example.com", out)
	})

	t.Run("output template referencing custom field extracts it", func(t *testing.T) {
		out, _ := runCrawl(t, func(o *types.Options) {
			o.OutputTemplate = "{{email}} - {{url}}"
		})
		require.Equal(t, "support@example.com - "+srv.URL, out)
	})

	t.Run("store-field email stores custom field without duplicating URL on stdout", func(t *testing.T) {
		out, storeDir := runCrawl(t, func(o *types.Options) {
			o.StoreFields = "email"
		})
		require.Equal(t, srv.URL, out)
		stored, err := os.ReadFile(filepath.Join(storeDir, "http_127.0.0.1_email.txt"))
		require.NoError(t, err)
		require.Equal(t, "support@example.com\n", string(stored))
	})
}
