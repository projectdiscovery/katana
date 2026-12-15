package crawler

import (
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/stretchr/testify/require"
)

func TestSPARoutesCollect(t *testing.T) {
	result := func(rawURL, contentType, body string) *output.Result {
		return &output.Result{
			Request:  &navigation.Request{URL: rawURL},
			Response: &navigation.Response{Headers: map[string]string{"content-type": contentType}, Body: body},
		}
	}
	const config = `[{path:"a",component:A},{path:"b",component:B}]`
	inScope := func(u string) bool { return strings.HasPrefix(u, "https://app.example/") }

	var routes spaRoutes
	routes.collect(result("https://app.example/main.js", "", config), inScope)
	routes.collect(result("https://app.example/bundle", "text/javascript; charset=utf-8", `[{path:"b",component:B},{path:"c",component:C}]`), inScope)
	routes.collect(result("https://cdn.other.example/main.js", "application/javascript", `[{path:"foreign",component:F}]`), inScope)
	routes.collect(result("https://app.example/", "text/html", `<script>[{path:"inline",component:I}]</script>`), inScope)
	require.Equal(t, []string{"a", "b", "c"}, routes.drain(), "routes come from in-scope scripts, each once")
	require.Empty(t, routes.drain())

	routes.collect(result("https://app.example/late.mjs", "", `[{path:"d",component:D},{path:"a",component:A}]`), inScope)
	require.Equal(t, []string{"d"}, routes.drain(), "a route already queued is not queued again")
}
