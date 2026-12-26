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

	for _, bad := range []string{
		"Cookie: session=super-secret-value",
		"Authorization: Bearer super-secret-value",
		"example.com=Cookie super-secret-value",
		"=Cookie: super-secret-value",
		"example.com:443=Cookie: super-secret-value",
		"https://example.com=Cookie: super-secret-value",
		"example.com=: super-secret-value",
	} {
		_, err := ParseHostHeaders([]string{bad})
		require.Error(t, err, bad)
		require.NotContains(t, err.Error(), "super-secret-value", "parse errors must not echo raw secret values")
	}
}

func TestWithHostHeaders(t *testing.T) {
	t.Run("empty host returns extra unchanged", func(t *testing.T) {
		extra := map[string]string{"X-Global": "1"}
		got := WithHostHeaders(extra, nil, map[string]string{"Cookie": "site=1"})
		require.Equal(t, extra, got)
	})

	t.Run("preserves site cookies when extra and host both carry Cookie", func(t *testing.T) {
		existing := map[string]string{"Cookie": "site=1; sid=site"}
		extra := map[string]string{"Cookie": "global=2", "X-Global": "keep"}
		host := map[string]string{"Cookie": "sid=host; tenant=3"}

		got := WithHostHeaders(extra, host, existing)
		require.Equal(t, "site=1; global=2; sid=host; tenant=3", got["Cookie"])
		require.Equal(t, "keep", got["X-Global"])
	})

	t.Run("case-insensitive cookie merge and non-cookie override", func(t *testing.T) {
		existing := map[string]string{"cookie": "site=1", "Authorization": "Basic orig"}
		extra := map[string]string{"cookie": "sid=extra", "authorization": "Bearer global"}
		host := map[string]string{"Cookie": "sid=host", "Authorization": "Bearer host"}

		got := WithHostHeaders(extra, host, existing)
		require.Equal(t, "site=1; sid=host", got["Cookie"])
		require.NotContains(t, got, "cookie")
		require.Equal(t, "Bearer host", got["Authorization"])
		require.NotContains(t, got, "authorization")
	})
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

// a host header written for a host in its own script reaches the request the
// crawl makes for it, which carries the ASCII form of the host
func TestHostHeadersMatchAnInternationalizedHost(t *testing.T) {
	headers, err := ParseHostHeaders([]string{"例子.中国=Cookie: session=1"})
	require.NoError(t, err)

	require.Equal(t, map[string]string{"Cookie": "session=1"}, headers.For("https://xn--fsqu00a.xn--fiqs8s/x"))
	require.Nil(t, headers.For("https://example.com/x"))
}

// a key written with a host in its own script is stored in the form the request
// carries, and the case is folded after that conversion
func TestHostHeadersKeyWithAnInternationalizedHost(t *testing.T) {
	headers, err := ParseHostHeaders([]string{"İ.example=Cookie: session=1"})
	require.NoError(t, err)

	require.Equal(t, map[string]string{"Cookie": "session=1"}, headers.For("https://xn--i-9bb.example/x"))
	require.Nil(t, headers.For("https://example.com/x"))
}
