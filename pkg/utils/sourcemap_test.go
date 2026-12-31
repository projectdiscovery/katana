package utils

import (
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSourceMapURL(t *testing.T) {
	require.Equal(t, "app.js.map", SourceMapURL(nil, "var a=1;\n//# sourceMappingURL=app.js.map\n"))
	require.Equal(t, "app.js.map", SourceMapURL(nil, "var a=1;\r\n//# sourceMappingURL=app.js.map\r\n"))
	require.Equal(t, "app.js.map", SourceMapURL(nil, "var a=1;\r\n//# sourceMappingURL=app.js.map \r\n"))
	require.Equal(t, "old.map", SourceMapURL(nil, "var a=1;\n//@ sourceMappingURL=old.map"))
	require.Equal(t, "second.map", SourceMapURL(nil, "//# sourceMappingURL=first.map\nvar a=1;\n//# sourceMappingURL=second.map\n"))
	require.Empty(t, SourceMapURL(nil, `var s="//# sourceMappingURL=in-a-string.map";`))
	require.Empty(t, SourceMapURL(nil, "var a=1;"))
	require.Equal(t, "app.js.map", SourceMapURL(nil, "var a=1;\n/*# sourceMappingURL=app.js.map */\n"))
	require.Equal(t, "app.js.map", SourceMapURL(nil, "var a=1;\n/*# sourceMappingURL=app.js.map*/\n"))
	require.Equal(t, "old.map", SourceMapURL(nil, "var a=1;\n/*@ sourceMappingURL=old.map */"))
	require.Equal(t, "second.map", SourceMapURL(nil, "//# sourceMappingURL=first.map\n/*# sourceMappingURL=second.map */\n"))
	require.Empty(t, SourceMapURL(nil, `var s="/*# sourceMappingURL=in-a-string.map */";`))

	// Directive-like text inside a multiline template literal is not a comment.
	require.Equal(t, "real.map", SourceMapURL(nil, "//# sourceMappingURL=real.map\nconst sample = `\n/*# sourceMappingURL=example.map */\n`;\n"))
	require.Equal(t, "real.map", SourceMapURL(nil, "//# sourceMappingURL=real.map\nconst sample = `\n//# sourceMappingURL=example.map\n`;\n"))
	require.Equal(t, "real.map", SourceMapURL(nil, "const sample = `\n/*# sourceMappingURL=example.map */\n`;\n//# sourceMappingURL=real.map\n"))
	// A later genuine block-comment directive still wins.
	require.Equal(t, "later.map", SourceMapURL(nil, "//# sourceMappingURL=real.map\nconst sample = `\n/*# sourceMappingURL=example.map */\n`;\n/*# sourceMappingURL=later.map */\n"))

	header := http.Header{}
	header.Set("SourceMap", "/maps/app.map")
	require.Equal(t, "/maps/app.map", SourceMapURL(header, "//# sourceMappingURL=app.js.map"))
	header = http.Header{}
	header.Set("X-SourceMap", "/maps/legacy.map")
	require.Equal(t, "/maps/legacy.map", SourceMapURL(header, ""))
}

func TestDecodeSourceMapDataURI(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte(`{"version":3}`))
	data, ok := DecodeSourceMapDataURI("data:application/json;charset=utf-8;base64," + encoded)
	require.True(t, ok)
	require.Equal(t, `{"version":3}`, string(data))

	data, ok = DecodeSourceMapDataURI(`data:application/json,%7B%22version%22%3A3%7D`)
	require.True(t, ok)
	require.Equal(t, `{"version":3}`, string(data))

	_, ok = DecodeSourceMapDataURI("app.js.map")
	require.False(t, ok)
	_, ok = DecodeSourceMapDataURI("data:application/json;base64,%%%")
	require.False(t, ok)
}

func TestSourceMapContents(t *testing.T) {
	contents, err := SourceMapContents([]byte(`{"version":3,"sources":["a.ts","b.ts","c.ts"],"sourcesContent":["fetch('/api/a')",null,""]}`))
	require.NoError(t, err)
	require.Equal(t, []string{"fetch('/api/a')"}, contents)

	contents, err = SourceMapContents([]byte(`{"version":3,"sections":[{"offset":{"line":0,"column":0},"map":{"version":3,"sourcesContent":["fetch('/api/section')"]}}]}`))
	require.NoError(t, err)
	require.Equal(t, []string{"fetch('/api/section')"}, contents)

	contents, err = SourceMapContents([]byte(`{"version":3,"sources":["a.ts"],"mappings":"AAAA"}`))
	require.NoError(t, err)
	require.Empty(t, contents)

	contents, err = SourceMapContents([]byte(")]}'\n" + `{"version":3,"sources":["a.ts"],"sourcesContent":["fetch('/api/xssi')"]}`))
	require.NoError(t, err)
	require.Equal(t, []string{"fetch('/api/xssi')"}, contents)

	contents, err = SourceMapContents([]byte(")]}\r\n" + `{"version":3,"sources":["a.ts"],"sourcesContent":["fetch('/api/xssi2')"]}`))
	require.NoError(t, err)
	require.Equal(t, []string{"fetch('/api/xssi2')"}, contents)

	_, err = SourceMapContents([]byte(`{"version":3,"sourcesContent":["trunc`))
	require.Error(t, err)
}
