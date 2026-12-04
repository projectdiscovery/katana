package crawler

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/graph"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func TestPathsFromGraph(t *testing.T) {
	t.Parallel()
	c := &Crawler{crawlGraph: graph.NewCrawlGraph()}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{
		UniqueID:         "home",
		OriginID:         emptyPageHash,
		URL:              "https://example.com/",
		NavigationAction: &types.Action{Type: types.ActionTypeLoadURL, Input: "https://example.com/", OriginID: emptyPageHash},
	}))

	paths, err := c.Paths()
	require.NoError(t, err)
	require.Len(t, paths, 1)
	require.Equal(t, "home", paths[0].TargetID)
	require.Len(t, paths[0].Steps, 1)

	empty := &Crawler{}
	paths, err = empty.Paths()
	require.NoError(t, err)
	require.Nil(t, paths)
}

func TestWritePathsExport(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var logs bytes.Buffer
	c := &Crawler{
		crawlGraph: graph.NewCrawlGraph(),
		options:    Options{DiagnosticsDir: dir},
		logger:     slog.New(slog.NewTextHandler(&logs, nil)),
	}
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{UniqueID: emptyPageHash, URL: "about:blank"}))
	require.NoError(t, c.writePathsExport())

	raw, err := os.ReadFile(filepath.Join(dir, "paths.json"))
	require.NoError(t, err)
	require.Equal(t, "[]", string(raw))

	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{
		UniqueID:         "home",
		OriginID:         emptyPageHash,
		URL:              "https://example.com/",
		NavigationAction: &types.Action{Type: types.ActionTypeLoadURL, Input: "https://example.com/", OriginID: emptyPageHash},
	}))
	require.NoError(t, c.crawlGraph.AddPageState(types.PageState{
		UniqueID: "orphan",
		URL:      "https://example.com/orphan",
	}))
	require.NoError(t, c.writePathsExport())

	raw, err = os.ReadFile(filepath.Join(dir, "paths.json"))
	require.NoError(t, err)
	var exported []*types.Path
	require.NoError(t, json.Unmarshal(raw, &exported))
	require.Len(t, exported, 1)
	require.Equal(t, "home", exported[0].TargetID)
	require.Contains(t, logs.String(), "orphan")
}
