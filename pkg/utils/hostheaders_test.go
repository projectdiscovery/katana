package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseHostHeaders(t *testing.T) {
	h, err := ParseHostHeaders([]string{
		"Example.com=Cookie: session=a=b",
		"example.com=X-Token: one",
		"api.example.com = Authorization: Bearer two",
	})
	require.NoError(t, err)
	require.Equal(t, map[string]string{"Cookie": "session=a=b", "X-Token": "one"}, h.For("https://EXAMPLE.com:8443/x"))
	require.Equal(t, map[string]string{"Authorization": "Bearer two"}, h.For("http://api.example.com/"))
	require.Nil(t, h.For("https://sub.example.com/"), "the host match is exact")
	require.Nil(t, h.For("https://example.org/"))
	require.Nil(t, HostHeaders(nil).For("https://example.com/"))

	for _, bad := range []string{"Cookie: a=b", "example.com=Cookie", "=Cookie: a", "example.com:443=Cookie: a", "https://example.com=Cookie: a", "example.com=: a"} {
		_, err := ParseHostHeaders([]string{bad})
		require.Error(t, err, bad)
	}
}

func TestMergeHeaderValue(t *testing.T) {
	require.Equal(t, "site=1; session=2", MergeHeaderValue("cookie", "site=1", "session=2"))
	require.Equal(t, "session=2", MergeHeaderValue("Cookie", "", "session=2"))
	require.Equal(t, "Bearer b", MergeHeaderValue("Authorization", "Bearer a", "Bearer b"))
	require.Equal(t, "site=1; sid=host", MergeHeaderValue("Cookie", "sid=site; site=1", "sid=host"), "a cookie with the same name is replaced")
}

func TestParseHostHeadersJoinsCookies(t *testing.T) {
	h, err := ParseHostHeaders([]string{"example.com=Cookie: a=1", "example.com=cookie: b=2", "example.com=X-Token: one", "example.com=X-Token: two"})
	require.NoError(t, err)
	require.Equal(t, map[string]string{"cookie": "a=1; b=2", "X-Token": "two"}, h.For("https://example.com/"))
}
