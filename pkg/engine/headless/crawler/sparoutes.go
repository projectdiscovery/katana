package crawler

import (
	"net/url"
	"path"
	"strings"
	"sync"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/katana/pkg/output"
	katanautils "github.com/projectdiscovery/katana/pkg/utils"
)

// spaRoutes holds the client-side routes found in the scripts the browser
// loaded. A route that no link on the page names is otherwise never visited,
// as clicking only reaches what the current view renders.
type spaRoutes struct {
	mu      sync.Mutex
	seen    map[string]struct{}
	pending []string
}

// collect records the routes of an in-scope script response. It runs on the
// request interception goroutine, so the crawl loop takes them with drain.
func (r *spaRoutes) collect(result *output.Result, inScope func(string) bool) {
	if result == nil || result.Request == nil || result.Response == nil || !isScriptResponse(result) {
		return
	}
	if inScope != nil && !inScope(result.Request.URL) {
		return
	}
	routes := katanautils.SPARoutes(result.Response.Body)
	if len(routes) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = make(map[string]struct{})
	}
	for _, route := range routes {
		if _, ok := r.seen[route]; ok {
			continue
		}
		r.seen[route] = struct{}{}
		r.pending = append(r.pending, route)
	}
}

func (r *spaRoutes) drain() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	routes := r.pending
	r.pending = nil
	return routes
}

func isScriptResponse(result *output.Result) bool {
	for name, value := range result.Response.Headers {
		if strings.EqualFold(name, "Content-Type") && strings.Contains(strings.ToLower(value), "javascript") {
			return true
		}
	}
	parsed, err := url.Parse(result.Request.URL)
	if err != nil {
		return false
	}
	ext := path.Ext(parsed.Path)
	return ext == ".js" || ext == ".mjs"
}

// spaRouteActions turns the routes found so far into page loads. An app that
// routes on the hash shows it in the URL of the page it rendered (/#/ or
// /#/home), so its routes go after #/; any other app's routes resolve against
// the document base, as its router does.
func (c *Crawler) spaRouteActions(browserPage *browser.BrowserPage, pageURL string) []*types.Action {
	routes := c.spaRoutes.drain()
	if len(routes) == 0 {
		return nil
	}
	page, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	baseURI := pageURL
	if value, err := browserPage.Eval(`() => document.baseURI`); err == nil {
		baseURI = baseOrPage(value.Value.Str(), pageURL)
	}
	base, err := url.Parse(baseURI)
	if err != nil {
		return nil
	}
	hashRouted := strings.HasPrefix(page.Fragment, "/")
	actions := make([]*types.Action, 0, len(routes))
	for _, route := range routes {
		var target *url.URL
		if hashRouted {
			routed := *page
			routed.Fragment = "/" + route
			routed.RawFragment = ""
			target = &routed
		} else {
			ref, err := url.Parse(route)
			if err != nil {
				continue
			}
			target = base.ResolveReference(ref)
		}
		actions = append(actions, &types.Action{Type: types.ActionTypeLoadURL, Input: target.String()})
	}
	return actions
}
