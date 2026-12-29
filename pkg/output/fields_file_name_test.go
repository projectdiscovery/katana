package output

import (
	"net/url"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// A field file is named after the host, and a host name can carry a character a
// file name cannot: an IPv6 literal is written with colons, which Windows
// refuses. The file could not be opened there and the field data was dropped
// without a word.
func TestFieldFileNamesAHostAFileNameCanCarry(t *testing.T) {
	for _, tc := range []struct {
		rawURL   string
		wantName string
	}{
		{rawURL: "http://[::1]:8080/page", wantName: "http___1_fqdn.txt"},
		{rawURL: "https://[2001:db8::1]/page", wantName: "https_2001_db8__1_fqdn.txt"},
		{rawURL: "https://example.com/page", wantName: "https_example.com_fqdn.txt"},
	} {
		parsed, err := url.Parse(tc.rawURL)
		require.NoError(t, err)
		require.Equal(t, tc.wantName, fieldFileName(parsed, "fqdn"), "fieldFileName(%s)", tc.rawURL)

		dir := t.TempDir()
		appendToFileField(dir, parsed, "fqdn", parsed.Hostname())
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		require.Len(t, entries, 1, "the field file was not written for %s", tc.rawURL)
		require.Equal(t, tc.wantName, entries[0].Name())
	}
}
