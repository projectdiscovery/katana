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
// Scripts are read once per URL, as each page load fetches the bundle again.
// Routes are not deduplicated by name: the same name in two apps resolves to
// two pages, so the crawl loop deduplicates the resolved targets instead.
type spaRoutes struct {
	mu             sync.Mutex
	scripts        map[string]struct{}
	targets        map[string]struct{}
	pending        []string
	pendingScripts []string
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
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, read := r.scripts[result.Request.URL]; read {
		return
	}
	if r.scripts == nil {
		r.scripts = make(map[string]struct{})
	}
	r.scripts[result.Request.URL] = struct{}{}

	routes := katanautils.SPARoutes(result.Response.Body)
	if len(routes) == 0 {
		return
	}
	r.pending = append(r.pending, routes...)
	for range routes {
		r.pendingScripts = append(r.pendingScripts, result.Request.URL)
	}
}

// newTarget records target and reports whether it was not queued before.
func (r *spaRoutes) newTarget(target string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.targets[target]; ok {
		return false
	}
	if r.targets == nil {
		r.targets = make(map[string]struct{})
	}
	r.targets[target] = struct{}{}
	return true
}

func (r *spaRoutes) drain() []string {
	routes, _ := r.drainWithScripts()
	return routes
}

// drainWithScripts takes the pending routes and, for each route, the script
// that declared it.
func (r *spaRoutes) drainWithScripts() ([]string, []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	routes, scripts := r.pending, r.pendingScripts
	r.pending = nil
	r.pendingScripts = nil
	return routes, scripts
}

// discard drops pending routes and forgets the scripts they came from, so a
// later page that loads those scripts reads their routes again.
func (r *spaRoutes) discard() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, script := range r.pendingScripts {
		delete(r.scripts, script)
	}
	r.pending = nil
	r.pendingScripts = nil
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

// spaRouteActions turns the routes found so far into page loads.
func (c *Crawler) spaRouteActions(browserPage *browser.BrowserPage, pageURL string) []*types.Action {
	routes, scripts := c.spaRoutes.drainWithScripts()
	if len(routes) == 0 {
		return nil
	}
	baseElement := ""
	if value, err := browserPage.Eval(`() => document.querySelector('base[href]') ? document.baseURI : ''`); err == nil {
		baseElement = value.Value.Str()
	}
	return c.spaRoutes.actionsByScript(c.options.AllowDestructiveActions, c.options.ScopeValidator, routes, scripts, pageURL, baseElement)
}

// actionsByScript resolves each script's routes against the base that script
// implies, so a root-hosted script next to a subpath bundle keeps its routes
// at the site root.
func (r *spaRoutes) actionsByScript(allowDestructive bool, inScope func(string) bool, routes, scripts []string, pageURL, baseElement string) []*types.Action {
	type routeGroup struct {
		script string
		routes []string
	}
	var groups []routeGroup
	index := make(map[string]int)
	for i, route := range routes {
		script := ""
		if i < len(scripts) {
			script = scripts[i]
		}
		at, ok := index[script]
		if !ok {
			at = len(groups)
			index[script] = at
			groups = append(groups, routeGroup{script: script})
		}
		groups[at].routes = append(groups[at].routes, route)
	}
	var actions []*types.Action
	for _, group := range groups {
		base := routerBase(baseElement, pageURL, []string{group.script}, group.routes)
		actions = append(actions, r.actions(allowDestructive, inScope, group.routes, pageURL, base)...)
	}
	return actions
}

// routerBase is the URL a history router's paths start from: the <base>
// element where the page has one, as Angular requires. Otherwise it is the
// folder the page shares with the scripts the routes came from, as an app
// built for a subpath (Vite base, React basename) serves its bundle and its
// pages there with no <base> element; an app at the root shares none, so its
// routes start from the origin.
func routerBase(baseElement, pageURL string, scripts, routes []string) string {
	if baseElement != "" {
		return baseElement
	}
	page, err := url.Parse(pageURL)
	if err != nil {
		return pageURL
	}
	pageDirs := strings.Split(strings.Trim(page.EscapedPath(), "/"), "/")
	shared := 0
	for _, script := range scripts {
		parsed, err := url.Parse(script)
		if err != nil || parsed.Scheme != page.Scheme || parsed.Host != page.Host {
			continue
		}
		scriptDirs := strings.Split(strings.Trim(path.Dir(parsed.EscapedPath()), "/"), "/")
		n := 0
		for n < len(pageDirs) && n < len(scriptDirs) && pageDirs[n] != "" && pageDirs[n] == scriptDirs[n] {
			n++
		}
		// a page inside the bundle's assets folder (/app/assets/ with
		// /app/assets/index.js) names the asset folder, not the app base
		if n > 1 && n == len(scriptDirs) && pageDirs[n-1] == "assets" {
			n--
		}
		shared = max(shared, n)
	}
	origin := page.Scheme + "://" + page.Host + "/"
	if shared == 0 {
		return origin
	}
	prefix := strings.Join(pageDirs[:shared], "/") + "/"
	// an app at the root whose bundle sits in a folder named like a route
	// declares its routes with that folder, so they start from the origin
	for _, route := range routes {
		if strings.HasPrefix(strings.TrimPrefix(route, "/")+"/", prefix) {
			return origin
		}
	}
	return origin + prefix
}

// actions resolves routes into page loads not queued before. An app that
// routes on the hash shows it in the URL of the page it rendered (/#/ or
// /#/home), so its routes go after #/; any other app's routes resolve against
// the document base, as its router does.
func (r *spaRoutes) actions(allowDestructive bool, inScope func(string) bool, routes []string, pageURL, baseURI string) []*types.Action {
	page, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	base, err := url.Parse(baseURI)
	if err != nil {
		return nil
	}
	hashRouted := strings.HasPrefix(page.Fragment, "/")
	actions := make([]*types.Action, 0, len(routes))
	for _, route := range routes {
		// a link to a logout page is never followed, and neither is its route;
		// the route is matched, as the path of a hash route URL is only "/"
		if logoutPattern.MatchString(route) {
			continue
		}
		// the gate for links reads the URL path, and a hash route is not in it
		if !allowDestructive && isDestructiveURL("/"+route) {
			continue
		}
		var target *url.URL
		if hashRouted {
			target = page.Clone()
			target.Fragment = "/" + route
			target.RawFragment = ""
		} else {
			ref, err := url.Parse(route)
			if err != nil {
				continue
			}
			target = base.ResolveReference(ref)
			// the base can name a destructive path that the route does not
			if !allowDestructive && isDestructiveURL(target.String()) {
				continue
			}
		}
		if target.Scheme != "http" && target.Scheme != "https" {
			continue
		}
		// links pass the scope check before they are queued; a hash route
		// sends no document request, so nothing would check it later
		if inScope != nil && !inScope(target.String()) {
			continue
		}
		if !r.newTarget(target.String()) {
			continue
		}
		actions = append(actions, &types.Action{Type: types.ActionTypeLoadURL, Input: target.String()})
	}
	return actions
}
