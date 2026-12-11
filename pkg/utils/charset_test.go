package utils

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDecodeTextBody(t *testing.T) {
	// The byte sequences below are the same characters written in the charset
	// named by the case, so a case proves the body is read as that charset.
	gbkLink := "<html><body><a href=\"/\xd6\xd0\xce\xc4\">x</a></body></html>"
	shiftJISLink := "<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=shift_jis\"></head>" +
		"<body><a href=\"/\x93\xfa\x96\x7b\x8c\xea\">x</a></body></html>"
	cp1251Link := "<html><head><meta charset=\"windows-1251\"></head>" +
		"<body><a href=\"/\xef\xf0\xe8\xe2\xe5\xf2\">x</a></body></html>"

	t.Run("a declared charset decodes the body", func(t *testing.T) {
		decoded := DecodeTextBody(gbkLink, "text/html; charset=gbk")
		require.Contains(t, decoded, `href="/中文"`)
	})

	t.Run("an http-equiv meta charset decodes the body", func(t *testing.T) {
		decoded := DecodeTextBody(shiftJISLink, "text/html")
		require.Contains(t, decoded, `href="/日本語"`)
	})

	t.Run("a meta charset decodes the body", func(t *testing.T) {
		decoded := DecodeTextBody(cp1251Link, "")
		require.Contains(t, decoded, `href="/привет"`)
	})

	t.Run("a utf-16 body is decoded from its bom", func(t *testing.T) {
		body := "\xff\xfe" + "h\x00i\x00"
		require.Equal(t, "hi", DecodeTextBody(body, "text/html"))
	})

	t.Run("a utf-8 bom is dropped", func(t *testing.T) {
		body := "\xef\xbb\xbf<a href=\"/x\">x</a>"
		require.Equal(t, `<a href="/x">x</a>`, DecodeTextBody(body, "text/html; charset=utf-8"))
	})

	t.Run("a stateful encoding is decoded even when its bytes are ascii", func(t *testing.T) {
		// ISO-2022-JP writes 世界 as ESC $ B @ $ 3 & ESC ( B: every byte is
		// ASCII, so the body being valid UTF-8 says nothing about the text.
		body := "<a href=\"/\x1b$B@$3&\x1b(B\">x</a>"
		decoded := DecodeTextBody(body, "text/html; charset=iso-2022-jp")
		require.Contains(t, decoded, `href="/世界"`)
	})

	t.Run("a utf-8 body is returned as it is", func(t *testing.T) {
		body := `<html><body><a href="/中文">x</a></body></html>`
		require.Equal(t, body, DecodeTextBody(body, "text/html; charset=utf-8"))
	})

	t.Run("a utf-8 body is kept over a wrong single byte label", func(t *testing.T) {
		// The label says latin-1 while the bytes are UTF-8, which is what a
		// misconfigured server sends; the bytes win, so the page keeps its text.
		body := `<a href="/café">x</a>`
		require.Equal(t, body, DecodeTextBody(body, "text/html; charset=iso-8859-1"))
	})

	t.Run("a body cut inside a character keeps its utf-8 over a wrong label", func(t *testing.T) {
		// -mrs cuts a body at a byte count, which can land inside a character.
		// The incomplete rune at the end must not hand a utf-8 page to the
		// decoder its label names.
		body := `<a href="/café">x</a><p>é`
		cut := body[:len(body)-1]
		decoded := DecodeTextBody(cut, "text/html; charset=iso-8859-1")
		require.Contains(t, decoded, `href="/café"`)
		require.NotContains(t, decoded, "cafÃ©")
	})

	t.Run("a body cut inside a character is not handed to the default decoder", func(t *testing.T) {
		// the same cut on a page that declares nothing: its ascii head says
		// nothing, and the bytes are still utf-8
		body := `<a href="/café">x</a><p>é`
		cut := body[:len(body)-1]
		decoded := DecodeTextBody(cut, "text/html")
		require.Contains(t, decoded, `href="/café"`)
		require.NotContains(t, decoded, "cafÃ©")
	})

	t.Run("a body that is not utf-8 is read as windows-1252 by default", func(t *testing.T) {
		// A page that declares nothing is decoded the way a browser decodes it.
		decoded := DecodeTextBody("<a href=\"/caf\xe9\">x</a>", "text/html")
		require.Contains(t, decoded, `href="/café"`)
	})

	t.Run("a declared charset decodes a json body", func(t *testing.T) {
		decoded := DecodeTextBody("{\"name\":\"\xef\xf0\xe8\"}", "application/json; charset=windows-1251")
		require.Equal(t, `{"name":"при"}`, decoded)
	})

	t.Run("a binary body is left alone", func(t *testing.T) {
		png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
		require.Equal(t, png, DecodeTextBody(png, "image/png"))
	})

	t.Run("an untyped binary body is left alone", func(t *testing.T) {
		// The magic bytes are what the content-type sniff reads later, so
		// rewriting them would hide the format.
		png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
		require.Equal(t, png, DecodeTextBody(png, ""))
	})

	t.Run("an empty body is returned as it is", func(t *testing.T) {
		require.Equal(t, "", DecodeTextBody("", "text/html; charset=gbk"))
	})
}

func TestIsTextualBody(t *testing.T) {
	png := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"

	tests := []struct {
		name        string
		content     string
		contentType string
		want        bool
	}{
		{"html", "<html></html>", "text/html", true},
		{"html with parameters", "<html></html>", "text/html; charset=gbk", true},
		{"svg", "<svg/>", "image/svg+xml", true},
		{"json", "{}", "application/json", true},
		{"javascript", "var a", "application/javascript", true},
		{"png", png, "image/png", false},
		{"png sniffed without a type", png, "", false},
		{"png sniffed as octet stream", png, "application/octet-stream", false},
		{"text sniffed without a type", "<html></html>", "", true},
		{"empty body without a type", "", "", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			require.Equal(t, test.want, IsTextualBody(test.content, test.contentType))
		})
	}
}

func TestIsTextualMediaType(t *testing.T) {
	for _, mediaType := range []string{
		"text/html", "text/plain", "application/xhtml+xml", "application/xml",
		"application/json", "application/problem+json", "image/svg+xml",
		"application/javascript", "text/javascript",
	} {
		require.True(t, IsTextualMediaType(mediaType), mediaType)
	}
	for _, mediaType := range []string{
		"image/png", "image/jpeg", "application/octet-stream", "application/pdf",
		"video/mp4", "font/woff2", "application/zip",
	} {
		require.False(t, IsTextualMediaType(mediaType), mediaType)
	}
}

// The caller that resolves the references in a page needs the same charset the
// decoder used: the query of a reference is encoded in it.
func TestTextBodyCharset(t *testing.T) {
	gbkBody := "<html><body><a href=\"/\xd6\xd0\xce\xc4\">x</a></body></html>"
	utf8Body := "<html><body><a href=\"/中文\">x</a></body></html>"

	require.Equal(t, "gbk", TextBodyCharset(gbkBody, "text/html; charset=gbk"))
	require.Equal(t, "windows-1251",
		TextBodyCharset("<html><head><meta charset=\"windows-1251\"></head><body>\xef\xf0</body></html>", ""))

	// A body that is already UTF-8 text is read as it is, whatever the header
	// claims, so there is no charset to put back into a query.
	require.Empty(t, TextBodyCharset(utf8Body, "text/html; charset=gbk"))
	require.Empty(t, TextBodyCharset(utf8Body, "text/html; charset=utf-8"))
	// A binary body has no text and no charset.
	require.Empty(t, TextBodyCharset("\x89PNG\r\n\x1a\n", "image/png"))
	require.Empty(t, TextBodyCharset("", "text/html; charset=gbk"))
}

// A page of plain ASCII on a non-UTF-8 site can still hold a character entity,
// and the character it decodes to has to go back out in the page's charset.
func TestTextBodyCharsetOfAnASCIIBody(t *testing.T) {
	require.Equal(t, "gbk", TextBodyCharset(`<a href="/m?q=&#20013;">x</a>`, "text/html; charset=gbk"))
	require.Empty(t, TextBodyCharset(`<a href="/m?q=&#20013;">x</a>`, "text/html"))
	// Non-ASCII bytes that are valid UTF-8 are UTF-8 text whatever the label.
	require.Empty(t, TextBodyCharset(`<a href="/m?q=é">x</a>`, "text/html; charset=latin-1"))
}

// A meta declaration is a meta element in the head, not text that looks like
// one: a charset= in a script body, in a link's href, in a comment or in a meta
// tag the body carries is not a declaration a browser would use.
func TestMetaCharsetLabelIgnoresTextThatOnlyLooksLikeADeclaration(t *testing.T) {
	cases := map[string]string{
		"script body": `<html><head><script>var a = "charset=gbk";</script></head><body>x</body></html>`,
		"link href":   `<html><head><link href="/s?charset=gbk"></head><body>x</body></html>`,
		"comment":     `<html><head><!-- <meta charset="gbk"> --></head><body>x</body></html>`,
		"title text":  `<html><head><title>charset=gbk</title></head><body>x</body></html>`,
		"in the body": `<html><head></head><body><meta charset="gbk"><a href="/s?q=&#20013;">x</a></body></html>`,
		"style text":  `<html><head><style>/* charset=gbk */</style></head><body>x</body></html>`,
	}
	for name, page := range cases {
		require.Empty(t, TextBodyCharset(page, "text/html"), name)
	}
}

// Both forms of the declaration count, and neither attribute order nor quoting
// changes the answer.
func TestMetaCharsetLabelReadsBothForms(t *testing.T) {
	cases := map[string]string{
		"charset double quotes": `<html><head><meta charset="gbk"></head><body>x</body></html>`,
		"charset single quotes": `<html><head><meta charset='gbk'></head><body>x</body></html>`,
		"charset bare":          `<html><head><meta charset=gbk></head><body>x</body></html>`,
		"content-type":          `<html><head><meta http-equiv="Content-Type" content="text/html; charset=gbk"></head><body>x</body></html>`,
		"content before equiv":  `<html><head><meta content="text/html; charset=gbk" http-equiv="content-type"></head><body>x</body></html>`,
		"uppercase attribute":   `<html><head><META CHARSET="gbk"></head><body>x</body></html>`,
	}
	for name, page := range cases {
		require.Equal(t, "gbk", TextBodyCharset(page, "text/html"), name)
	}
}

// The scan covers the first 1024 bytes of the head and stops at the body,
// whichever comes first.
func TestMetaCharsetLabelStopsAtTheBodyAndAt1024Bytes(t *testing.T) {
	padding := strings.Repeat("<!-- pad -->", 200)
	require.Greater(t, len(padding), encodingSniffLen)
	late := `<html><head>` + padding + `<meta charset="gbk"></head><body>x</body></html>`
	require.Empty(t, TextBodyCharset(late, "text/html"), "a declaration past the 1024 bytes a browser scans")

	early := `<html><head>` + strings.Repeat("<!-- pad -->", 5) + `<meta charset="gbk"></head><body>x</body></html>`
	require.Equal(t, "gbk", TextBodyCharset(early, "text/html"), "a declaration inside the bytes a browser scans")
}

// A charset the header names is the declaration, and a meta tag cannot
// override it, UTF-8 included.
func TestTextBodyCharsetHeaderBeatsAMetaTag(t *testing.T) {
	page := `<html><head><meta charset="gbk"></head><body><a href="/s?q=&#20013;">x</a></body></html>`
	require.Empty(t, TextBodyCharset(page, "text/html; charset=utf-8"),
		"an explicit UTF-8 header is not overridden by a meta tag")
	require.Equal(t, "shift_jis", TextBodyCharset(page, "text/html; charset=shift_jis"),
		"the header decides even when the page names another charset")
}

// A meta declaration is the only declaration a page can make for itself, and
// DetermineEncoding does not report it as certain. It still decides the charset
// a reference in the page is written in, so it has to survive an ASCII body.
func TestTextBodyCharsetOfAMetaDeclaredASCIIBody(t *testing.T) {
	metaGBK := `<html><head><meta charset="gbk"></head><body><a href="/s?q=&#20013;">x</a></body></html>`
	metaHTTPEquiv := `<html><head><meta http-equiv="Content-Type" content="text/html; charset=shift_jis"></head>` +
		`<body><a href="/s?q=&#19990;">x</a></body></html>`

	require.Equal(t, "gbk", TextBodyCharset(metaGBK, "text/html"))
	require.Equal(t, "shift_jis", TextBodyCharset(metaHTTPEquiv, "text/html"))
	// A declaration this build does not know is not a charset to encode to.
	require.Empty(t, TextBodyCharset(`<html><head><meta charset="x-unknown"></head><body>x</body></html>`, "text/html"))
	// An undeclared ASCII page keeps the default of the specification out of it.
	require.Empty(t, TextBodyCharset(`<html><body><a href="/s?q=&#20013;">x</a></body></html>`, "text/html"))
	// A meta declaration naming UTF-8 leaves the query alone.
	require.Empty(t, TextBodyCharset(`<html><head><meta charset="utf-8"></head><body>x</body></html>`, "text/html"))

	t.Run("a meta declaration naming utf-8 stops scanning before later meta tags", func(t *testing.T) {
		page := `<html><head><meta charset="utf-8"><meta charset="gbk"></head><body><a href="/s?q=&#20013;">x</a></body></html>`
		require.Empty(t, TextBodyCharset(page, "text/html"))

		httpEquiv := `<html><head><meta http-equiv="Content-Type" content="text/html; charset=utf-8"><meta charset="gbk"></head><body><a href="/s?q=&#20013;">x</a></body></html>`
		require.Empty(t, TextBodyCharset(httpEquiv, "text/html"))
	})
}

func TestTrimPartialRune(t *testing.T) {
	t.Run("does not strip complete rune followed by stray continuation byte", func(t *testing.T) {
		s := "caf\xc3\xa9\x80"
		require.Equal(t, s, trimPartialRune(s))
	})

	t.Run("does not strip invalid utf-8 lead bytes", func(t *testing.T) {
		for _, b := range []byte{0xC0, 0xC1, 0xF5, 0xF8, 0xFE, 0xFF} {
			s := "café" + string([]byte{b})
			require.Equal(t, s, trimPartialRune(s), "byte 0x%02x", b)
		}
	})

	t.Run("does not misclassify short non-utf-8 string ending in high byte", func(t *testing.T) {
		require.Equal(t, "caf\xe9", trimPartialRune("caf\xe9"))
		require.Equal(t, "café", DecodeTextBody("caf\xe9", "text/html"))
	})

	t.Run("does not strip invalid overlong or surrogate prefixes", func(t *testing.T) {
		for _, s := range []string{"é\xe0\x80", "é\xed\xa0", "é\xf0\x80", "é\xf4\x90"} {
			require.Equal(t, s, trimPartialRune(s))
		}
	})

	t.Run("trims incomplete trailing utf-8 rune when prefix has non-ascii utf-8", func(t *testing.T) {
		full := "café中"
		require.Equal(t, "café", trimPartialRune(full[:len(full)-1]))
		require.Equal(t, "café", trimPartialRune(full[:len(full)-2]))
	})
}

func TestDecodeTextBodyESCBypassRestrictedToISO2022JP(t *testing.T) {
	// A UTF-8 page containing an ANSI escape byte (0x1b) with a wrong single-byte
	// label must keep its UTF-8 text instead of being re-decoded as latin-1.
	body := "<pre>\x1b[31mcafé\x1b[0m</pre>"
	require.Equal(t, body, DecodeTextBody(body, "text/html; charset=iso-8859-1"))
	require.Equal(t, body, DecodeTextBody(body, "text/html"))
}

func TestDecodeTextBodyIgnoresMetaCharsetInBody(t *testing.T) {
	// <meta charset="gbk"> inside <body> must not override decoding or charset detection.
	latinBody := "<html><head></head><body><meta charset=\"gbk\"><a href=\"/caf\xe9\">x</a></body></html>"
	decoded := DecodeTextBody(latinBody, "text/html")
	require.Contains(t, decoded, `href="/café"`)
	require.Equal(t, "windows-1252", TextBodyCharset(latinBody, "text/html"))

	gbkBytesInBody := "<html><head></head><body><meta charset=\"gbk\"><a href=\"/\xd6\xd0\xce\xc4\">x</a></body></html>"
	require.NotContains(t, DecodeTextBody(gbkBytesInBody, "text/html"), `href="/中文"`)
	require.NotEqual(t, "gbk", TextBodyCharset(gbkBytesInBody, "text/html"))
}
