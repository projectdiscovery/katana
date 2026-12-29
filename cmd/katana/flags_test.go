package main

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// readFlags registers every flag on one set, and the set panics when two flags
// share a name or a shorthand. A crawl flag that clashes with an existing one
// takes the binary down before it can read any input, which no engine test
// reaches, so the set is built here.
func TestReadFlagsRegistersEachFlagOnce(t *testing.T) {
	args := os.Args
	os.Args = []string{"katana"}
	t.Cleanup(func() { os.Args = args })
	// the flag set reads and writes its config under the user's config
	// directory, which prefers XDG_CONFIG_HOME on Linux and AppData on Windows
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())

	flagSet, err := readFlags()
	require.NoError(t, err)
	require.NotNil(t, flagSet)

	classify := flagSet.CommandLine.Lookup("page-classify")
	require.NotNil(t, classify, "the classifier flag is not registered")
	require.Equal(t, "false", classify.DefValue, "the classifier is on by default")
}
