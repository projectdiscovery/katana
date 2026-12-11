package navigation

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// A browser sends the query of a link in the charset of the page it is on,
// while the path is always UTF-8. The reference is decoded to text before it
// is resolved, so the query has to be put back into that charset here.
func TestEncodeQueryInCharset(t *testing.T) {
	t.Run("a gbk page sends its query as gbk bytes", func(t *testing.T) {
		require.Equal(t, "/s?q=%D6%D0%CE%C4", EncodeQueryInCharset("/s?q=中文", "gbk"))
	})

	t.Run("a shift_jis page sends its query as shift_jis bytes", func(t *testing.T) {
		require.Equal(t, "/s?q=%93%FA%96%7B%8C%EA", EncodeQueryInCharset("/s?q=日本語", "shift_jis"))
	})

	t.Run("the parameters keep their order and their separators", func(t *testing.T) {
		require.Equal(t,
			"/s?a=1&q=%D6%D0%CE%C4&b=2",
			EncodeQueryInCharset("/s?a=1&q=中文&b=2", "gbk"))
	})

	t.Run("a plus in a query is a plus", func(t *testing.T) {
		require.Equal(t, "/s?q=a+b%D6%D0%CE%C4", EncodeQueryInCharset("/s?q=a+b中文", "gbk"))
	})

	t.Run("a utf-8 page is left alone", func(t *testing.T) {
		for _, name := range []string{"", "utf-8", "UTF-8"} {
			require.Equal(t, "/s?q=中文", EncodeQueryInCharset("/s?q=中文", name))
		}
	})

	t.Run("an ascii query is left alone", func(t *testing.T) {
		require.Equal(t, "/s?q=abc&r=%20x", EncodeQueryInCharset("/s?q=abc&r=%20x", "gbk"))
	})

	t.Run("a query already written in the page charset is left alone", func(t *testing.T) {
		// The page wrote the GBK bytes itself, so the escapes hold bytes that
		// are not UTF-8 text and re-encoding them would double-encode.
		require.Equal(t, "/s?q=%D6%D0%CE%C4", EncodeQueryInCharset("/s?q=%D6%D0%CE%C4", "gbk"))
	})

	t.Run("a malformed escape is left alone", func(t *testing.T) {
		require.Equal(t, "/s?q=%zz中文", EncodeQueryInCharset("/s?q=%zz中文", "gbk"))
	})

	t.Run("an unknown charset is left alone", func(t *testing.T) {
		require.Equal(t, "/s?q=中文", EncodeQueryInCharset("/s?q=中文", "no-such-charset"))
	})

	t.Run("a url with no query is left alone", func(t *testing.T) {
		require.Equal(t, "/中文", EncodeQueryInCharset("/中文", "gbk"))
	})
}

// The URL a reference resolves to is the whole reason the charset travels with
// the response: the path is UTF-8 on the wire, the query is the page's charset.
func TestResponseAbsoluteURLEncodesTheQueryInThePageCharset(t *testing.T) {
	parsed, err := url.Parse("https://example.com/dir/page.html")
	require.NoError(t, err)
	resp := Response{Charset: "gbk", Resp: &http.Response{Request: &http.Request{URL: parsed}}}

	require.Equal(t, "https://example.com/s?q=%D6%D0%CE%C4", resp.AbsoluteURL("/s?q=中文"))
	require.Equal(t, "https://example.com/%E4%B8%AD%E6%96%87?q=%D6%D0%CE%C4",
		resp.AbsoluteURL("/中文?q=中文"))

	resp.Charset = ""
	require.Equal(t, "https://example.com/s?q=中文", resp.AbsoluteURL("/s?q=中文"))
}
