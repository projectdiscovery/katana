package crawler

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/cartography"
	"github.com/projectdiscovery/katana/pkg/engine/headless/graph"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func TestSamplePaths(t *testing.T) {
	t.Parallel()
	paths := []*types.Path{{TargetID: "a"}, {TargetID: "b"}, {TargetID: "c"}, {TargetID: "d"}}
	require.Nil(t, samplePaths(paths, 0))
	require.ElementsMatch(t, paths, samplePaths(paths, 10))

	// A sample is a subset without repeats, and over many draws every path
	// shows up, not only the first n.
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		got := samplePaths(paths, 2)
		require.Len(t, got, 2)
		require.NotEqual(t, got[0].TargetID, got[1].TargetID)
		for _, p := range got {
			seen[p.TargetID] = true
		}
	}
	require.Len(t, seen, 4)
	require.Equal(t, "a", paths[0].TargetID, "the caller's slice must not be reordered")
}

func TestCrawledOrigins(t *testing.T) {
	t.Parallel()
	c := &Crawler{crawlGraph: graph.NewCrawlGraph()}
	for i, u := range []string{"about:blank", "https://example.com/a", "https://example.com/b?x=1", "http://api.example.com:8080/", "data:text/html,x"} {
		require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: string(rune('a' + i)), URL: u}))
	}
	require.Equal(t, []string{"http://api.example.com:8080", "https://example.com"}, c.crawledOrigins())
}

func TestWarnProfileClear(t *testing.T) {
	t.Parallel()
	origins := []string{"https://example.com"}
	for _, tc := range []struct {
		name string
		opts Options
		warn bool
	}{
		{name: "fresh profile", opts: Options{}},
		{name: "user data dir", opts: Options{UserDataDir: "/profile"}, warn: true},
		{name: "remote browser", opts: Options{ChromeWSUrl: "ws://127.0.0.1:9222"}, warn: true},
	} {
		var buf bytes.Buffer
		c := &Crawler{logger: slog.New(slog.NewTextHandler(&buf, nil)), options: tc.opts}
		c.warnProfileClear(origins)
		if !tc.warn {
			require.Empty(t, buf.String(), tc.name)
			continue
		}
		require.Contains(t, buf.String(), "level=WARN", tc.name)
		require.Contains(t, buf.String(), "https://example.com", tc.name)
	}
}

func TestRewalkExportAndResults(t *testing.T) {
	t.Parallel()
	var nilCrawler *Crawler
	require.Nil(t, nilCrawler.RewalkResults())

	dir := t.TempDir()
	c := &Crawler{options: Options{DiagnosticsDir: dir}}
	require.NoError(t, c.writeRewalkExport())
	_, err := os.Stat(filepath.Join(dir, "rewalk.json"))
	require.ErrorIs(t, err, os.ErrNotExist)

	c.rewalkResults = []RewalkResult{{
		TargetID:     "target-1",
		TargetURL:    "https://example.com/a",
		Outcome:      cartography.OutcomeMatch,
		ObservedURLs: []string{"https://example.com/a", "https://example.com/a"},
	}}
	require.Len(t, c.RewalkResults(), 1)
	require.NoError(t, c.writeRewalkExport())

	raw, err := os.ReadFile(filepath.Join(dir, "rewalk.json"))
	require.NoError(t, err)
	var exported []RewalkResult
	require.NoError(t, json.Unmarshal(raw, &exported))
	require.Equal(t, c.rewalkResults, exported)
}

func TestMaybeRewalkSkipsCancelledContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	g := graph.NewCrawlGraph()
	require.NoError(t, g.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))
	require.NoError(t, g.AddPageState(types.PageState{
		UniqueID:         "home",
		OriginID:         emptyPageHash,
		URL:              "https://example.com/",
		NavigationAction: &types.Action{Type: types.ActionTypeLoadURL, Input: "https://example.com/", OriginID: emptyPageHash},
	}))

	// A non-nil launcher with no pool pages would error/warn if maybeRewalk
	// did not return early on a cancelled context.
	var buf bytes.Buffer
	c := &Crawler{
		crawlGraph: g,
		launcher:   &browser.Launcher{},
		logger:     slog.New(slog.NewTextHandler(&buf, nil)),
		options:    Options{RewalkSample: 1},
	}
	c.maybeRewalk(ctx)
	require.Empty(t, buf.String())
	require.Nil(t, c.RewalkResults())
}
