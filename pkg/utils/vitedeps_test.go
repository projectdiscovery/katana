package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestViteMapDeps(t *testing.T) {
	body := `const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/chunks/a.1.js","./b.2.js",'assets/c.css'])))=>i.map(i=>d[i]);`
	require.Equal(t, []string{"assets/chunks/a.1.js", "./b.2.js", "assets/c.css"}, ViteMapDeps(body))
	require.Empty(t, ViteMapDeps(`var deps=["assets/a.js"]`))

	require.True(t, IsBaseRelativeViteDep("assets/chunks/a.1.js"))
	require.False(t, IsBaseRelativeViteDep("./b.2.js"))
	require.False(t, IsBaseRelativeViteDep("../b.2.js"))
	require.False(t, IsBaseRelativeViteDep("/assets/b.js"))
}
