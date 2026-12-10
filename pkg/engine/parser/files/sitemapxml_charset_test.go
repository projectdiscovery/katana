package files

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseReaderNonUTF8Encoding(t *testing.T) {
	// 0xe9 is "é" in ISO-8859-1 and is invalid UTF-8 on its own
	latin1 := []byte("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><urlset><url><loc>http://a.test/caf\xe9</loc></url></urlset>")
	sitemap, err := parseReader(bytes.NewReader(latin1))
	require.NoError(t, err)
	require.Len(t, sitemap.URLs, 1)
	require.Equal(t, "http://a.test/café", sitemap.URLs[0].Loc)

	utf8 := []byte(`<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>http://a.test/x</loc></url></urlset>`)
	sitemap, err = parseReader(bytes.NewReader(utf8))
	require.NoError(t, err)
	require.Len(t, sitemap.URLs, 1)
}

func TestParseReaderPlainTextSitemap(t *testing.T) {
	body := "\ufeffhttp://a.test/x\r\n\r\nhttps://a.test/y\nnot a url\n"
	sitemap, err := parseReader(bytes.NewReader([]byte(body)))
	require.NoError(t, err)
	require.Len(t, sitemap.URLs, 2)
	require.Equal(t, "http://a.test/x", sitemap.URLs[0].Loc)
	require.Equal(t, "https://a.test/y", sitemap.URLs[1].Loc)

	// an xml sitemap with a leading BOM and whitespace is still decoded as xml
	xmlBody := "\ufeff\n<urlset><url><loc>http://a.test/z</loc></url></urlset>"
	sitemap, err = parseReader(bytes.NewReader([]byte(xmlBody)))
	require.NoError(t, err)
	require.Len(t, sitemap.URLs, 1)
}
