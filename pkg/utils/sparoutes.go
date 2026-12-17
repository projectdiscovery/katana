package utils

import (
	"regexp"
	"strings"
)

// spaChildrenKeyRegex matches the "children:" key that precedes a child route array.
var spaChildrenKeyRegex = regexp.MustCompile(`\bchildren\s*:\s*$`)

// spaPathKeyRegex matches the "path" key before ":" in an object literal.
var spaPathKeyRegex = regexp.MustCompile(`\bpath\s*$`)

// spaRouteRegex matches a path literal followed by a key only route configs
// use. "path" alone also names cookie, fetch and SVG options, so the key after
// it is what marks an Angular, Vue Router or React Router route.
var spaRouteRegex = regexp.MustCompile("\\bpath\\s*:\\s*(?:\"([^\"\\n]*)\"|'([^'\\n]*)'|`([^`\\n]*)`)\\s*,\\s*(" +
	// Angular
	"component|loadComponent|loadChildren|redirectTo|children|canActivate|canActivateChild|canDeactivate|canMatch|canLoad|pathMatch|title|resolve|outlet|providers|runGuardsAndResolvers|" +
	// Vue Router
	"name|redirect|meta|props|alias|beforeEnter|components|" +
	// React Router
	"element|Component|lazy|loader|action|errorElement|ErrorBoundary|caseSensitive|handle|shouldRevalidate" +
	")\\s*:")

// maxSPARoutes bounds the routes taken from one script, as each one becomes a
// page load.
const maxSPARoutes = 500

// maxSPARouteLen bounds the length of a joined route path to prevent quadratic
// memory growth on deeply nested scripts.
const maxSPARouteLen = 2048

// maxSPARegexLen bounds how far routeNester.scan looks ahead for a regex
// literal's closing slash so unclosed character classes stay linear.
const maxSPARegexLen = 512

// SPARoutes returns the static paths of the client-side routes a JavaScript
// bundle declares, without a leading slash so they resolve against the app
// base. A child route is joined to its parent unless its path is absolute.
// Paths with parameters or wildcards are left out, as they need a value.
func SPARoutes(body string) []string {
	if !strings.Contains(body, "path") {
		return nil
	}
	matches := spaRouteRegex.FindAllStringSubmatchIndex(body, -1)
	if len(matches) == 0 {
		return nil
	}
	var routes []string
	seen := map[string]bool{}
	nester := newRouteNester()
	// from the start, so a children array whose owner the regex missed is seen
	pos := 0
	for _, loc := range matches {
		nester.scan(body, pos, loc[0])
		pos = loc[1]
		path := spanText(body, loc[2], loc[3]) + spanText(body, loc[4], loc[5]) + spanText(body, loc[6], loc[7])
		// devalue and some minifiers write "/" as \u002F or \/
		if strings.ContainsRune(path, '\\') {
			path = unescapeURLChars(path)
		}
		route, ok := nester.route(path)
		if !ok || route == "" || strings.Contains(route, "${") || strings.ContainsRune(route, '\\') || seen[route] || strings.ContainsAny(route, ":*?#()[] ") || strings.Contains(route, "//") {
			continue
		}
		route = strings.Clone(route)
		seen[route] = true
		routes = append(routes, route)
		if len(routes) == maxSPARoutes {
			break
		}
	}
	return routes
}

func spanText(s string, start, end int) string {
	if start < 0 {
		return ""
	}
	return s[start:end]
}

// routeFrame is an open { or [ between route matches. A children array carries
// the joined path of the route that owns it, and every frame inside inherits it.
// A children array whose owner was not recognized as a route is orphaned: its
// routes have an unknown prefix, and would be wrong URLs without it.
type routeFrame struct {
	prefix   string
	route    string
	named    bool
	orphaned bool
	hasPath  bool
}

// routeNester follows bracket depth across the text between route matches, so
// a route's path can be joined to the routes whose children arrays enclose it.
// Comments, strings, and regex literals are skipped.
type routeNester struct {
	frames []routeFrame
}

func newRouteNester() *routeNester {
	return &routeNester{frames: []routeFrame{{}}}
}

func (n *routeNester) top() *routeFrame {
	return &n.frames[len(n.frames)-1]
}

func (n *routeNester) scan(body string, from, to int) {
	for i := from; i < to; i++ {
		switch c := body[i]; c {
		case '/':
			// a brace in a comment or regex literal is not a closer
			if i+1 < to && body[i+1] == '*' {
				end := strings.Index(body[i+2:to], "*/")
				if end < 0 {
					return
				}
				i += end + 3
			} else if i+1 < to && body[i+1] == '/' {
				end := strings.IndexByte(body[i:to], '\n')
				if end < 0 {
					return
				}
				i += end
			} else if regexAllowedAt(body, i) {
				if end := skipRegexLiteral(body[:min(to, i+maxSPARegexLen)], i); end > i {
					i = end - 1
				}
			}
		case '"', '\'', '`':
			for i++; i < to && body[i] != c; i++ {
				if body[i] == '\\' {
					i++
				}
			}
		case ':':
			if spaPathKeyRegex.MatchString(body[max(0, i-16):i]) {
				n.top().hasPath = true
			}
		case '{':
			n.frames = append(n.frames, routeFrame{prefix: n.top().prefix, orphaned: n.top().orphaned})
		case '[':
			frame := routeFrame{prefix: n.top().prefix, orphaned: n.top().orphaned}
			if spaChildrenKeyRegex.MatchString(body[max(0, i-32):i]) {
				if n.top().named {
					frame.prefix = n.top().route
				} else if n.top().hasPath {
					frame.orphaned = true
				}
			}
			n.frames = append(n.frames, frame)
		case '}', ']':
			// a closer whose opener the scan missed, such as a bracket in a regex
			// literal, resets the outermost frame instead of popping it
			if len(n.frames) == 1 {
				n.frames[0] = routeFrame{}
				continue
			}
			n.frames = n.frames[:len(n.frames)-1]
		}
	}
}

// route records path as the route of the object being read and returns it
// joined to its parent, or false when the parent is unknown.
func (n *routeNester) route(path string) (string, bool) {
	absolute := strings.HasPrefix(path, "/")
	if absolute {
		n.top().orphaned = false
	} else if n.top().orphaned {
		return "", false
	}
	route := strings.TrimPrefix(path, "/")
	if !absolute && n.top().prefix != "" {
		prefix := strings.TrimSuffix(n.top().prefix, "/")
		if route == "" {
			route = prefix
		} else if prefix != "" {
			if len(prefix)+1+len(route) > maxSPARouteLen {
				n.top().orphaned = true
				return "", false
			}
			route = prefix + "/" + route
		}
	}
	if len(route) > maxSPARouteLen {
		n.top().orphaned = true
		return "", false
	}
	n.top().route = route
	n.top().named = true
	return route, true
}
