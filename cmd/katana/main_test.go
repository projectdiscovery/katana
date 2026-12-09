package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCollectConfigExplicitFlags(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Generated default configs only contain commented examples and must not
	// mark any flags as explicit.
	defaultCfg := filepath.Join(dir, "default.yaml")
	require.NoError(t, os.WriteFile(defaultCfg, []byte("# katana config\n#depth: 3\n#dom-wait-time: 5\n"), 0o600))

	explicit := make(map[string]bool)
	collectConfigExplicitFlags(explicit, defaultCfg, filepath.Join(dir, "missing.yaml"))
	require.Empty(t, explicit)

	// Explicit keys (including false bools) are recorded; null keys are skipped.
	customCfg := filepath.Join(dir, "custom.yaml")
	require.NoError(t, os.WriteFile(customCfg, []byte("dom-wait-time: 9\nfilter-similar: false\ndepth:\n"), 0o600))

	collectConfigExplicitFlags(explicit, defaultCfg, customCfg)
	require.True(t, explicit["dom-wait-time"])
	require.True(t, explicit["filter-similar"])
	require.False(t, explicit["depth"])
}
