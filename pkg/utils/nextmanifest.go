package utils

import (
	"regexp"
	"strings"
)

var (
	nextManifestAssetRegex = regexp.MustCompile(`["'](static/(?:chunks|css)/[^"'\s]+\.(?:js|css))["']`)
	nextManifestRouteRegex = regexp.MustCompile(`["'](/[^"'\s]*)["']\s*:`)
	// Next.js 15 leaves a page out of the keys when /_app loads all its
	// files, so sortedPages is the only place it is named
	nextManifestSortedPagesRegex = regexp.MustCompile(`["']?sortedPages["']?\s*:\s*\[`)
	// the list ends at the first ] outside a string, as /post/[id] has one inside
	// a bare identifier is a value devalue hoisted into a parameter; it is
	// skipped, so the entries after it are still read
	nextManifestSortedEntryRegex = regexp.MustCompile(`^\s*(?:"(/[^"]*)"|'(/[^']*)'|[A-Za-z_$][\w$]*)\s*(,|\])`)
	// literal rewrite paths include absolute destinations; a dynamic :param,
	// route group or catch-all is filtered after the scheme and host are removed
	nextManifestRewriteRegex = regexp.MustCompile(`["']?(source|destination)["']?\s*:\s*(?:"((?:https?://[^"\s]+|/[^"\s]*))"|'((?:https?://[^'\s]+|/[^'\s]*))')`)
	// Next adds this rewrite when a relative assetPrefix differs from basePath
	nextManifestAssetPrefixRewriteRegex = regexp.MustCompile(`["']?source["']?\s*:\s*["']([^"']*)/_next/:path\+["']\s*,\s*["']?destination["']?\s*:\s*["']([^"']*)/_next/:path\+["']`)
	nextManifestRewriteParamRegex       = regexp.MustCompile(`:([A-Za-z_][A-Za-z0-9_]*)`)
)

// nextInternalPages are Next.js page wrappers, not routes a server answers.
var nextInternalPages = map[string]bool{"/_app": true, "/_document": true, "/_error": true}

// IsNextBuildManifest reports whether path is a Next.js _buildManifest.js,
// which lists every page route of the app and the chunk files each one loads.
func IsNextBuildManifest(path string) bool {
	return strings.HasSuffix(path, "/_buildManifest.js") && strings.Contains(path, "/_next/static/")
}

// ParseNextBuildManifest returns the page routes and the chunk and CSS files
// a Next.js _buildManifest.js names. Both the plain object form and the
// minified function form keep these as string literals. Literal rewrite
// source and destination paths count as routes too. Dynamic routes such
// as /post/[id] are left out, as they need a value to be requested.
func ParseNextBuildManifest(body string) (routes, assets []string) {
	// Next.js 15 serializes the manifest with devalue, which writes "/" as \u002F
	body = unescapeURLChars(body)
	seen := map[string]bool{}
	addRoute := func(route string) {
		if seen[route] || nextInternalPages[route] || strings.Contains(route, "[") {
			return
		}
		seen[route] = true
		routes = append(routes, route)
	}
	for _, match := range nextManifestRouteRegex.FindAllStringSubmatch(body, -1) {
		addRoute(match[1])
	}
	for _, loc := range nextManifestSortedPagesRegex.FindAllStringIndex(body, -1) {
		rest := body[loc[1]:]
		for {
			match := nextManifestSortedEntryRegex.FindStringSubmatch(rest)
			if match == nil {
				break
			}
			if route := match[1] + match[2]; route != "" {
				addRoute(route)
			}
			rest = rest[len(match[0]):]
			if match[3] == "]" {
				break
			}
		}
	}
	// a rewrite path with :param, (group) or * is a pattern, not a URL; a
	// backreference such as $1 is a pattern in an absolute destination or when
	// the source capturing it is a pattern, not a literal path such as /give/$5
	var lastSource string
	for _, match := range nextManifestRewriteRegex.FindAllStringSubmatch(body, -1) {
		value := match[2] + match[3]
		path := nextManifestRewritePath(value)
		if match[1] == "source" {
			lastSource = path
		}
		if nextManifestRewriteQueryHasParam(value, lastSource) {
			continue
		}
		if strings.Contains(path, "$") && (strings.Contains(value, "://") || (match[1] == "destination" && strings.ContainsAny(lastSource, ":(*"))) {
			continue
		}
		if !strings.ContainsAny(path, ":(*") {
			addRoute(value)
		}
	}
	for _, match := range nextManifestAssetRegex.FindAllStringSubmatch(body, -1) {
		if asset := match[1]; !seen[asset] {
			seen[asset] = true
			assets = append(assets, asset)
		}
	}
	return routes, assets
}

func nextManifestRewritePath(value string) string {
	if cut := strings.IndexAny(value, "?#"); cut >= 0 {
		value = value[:cut]
	}
	scheme := strings.Index(value, "://")
	if scheme < 0 {
		return value
	}
	rest := value[scheme+3:]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		return rest[slash:]
	}
	return "/"
}

// nextManifestRewriteQueryHasParam reports whether a rewrite query string has
// a :param placeholder named by the source pattern. A colon in an embedded URL
// scheme, a time value or literal text such as site:example.com is literal.
func nextManifestRewriteQueryHasParam(value, source string) bool {
	start := strings.IndexByte(value, '?')
	if start < 0 {
		return false
	}
	query := value[start+1:]
	if cut := strings.IndexByte(query, '#'); cut >= 0 {
		query = query[:cut]
	}
	sourceParams := nextManifestRewriteParamRegex.FindAllStringSubmatch(source, -1)
	if len(sourceParams) == 0 {
		return false
	}
	for _, match := range nextManifestRewriteParamRegex.FindAllStringSubmatch(query, -1) {
		for _, param := range sourceParams {
			if match[1] == param[1] {
				return true
			}
		}
	}
	return false
}

// NextBuildManifestRouteBasePath returns the path page routes live under.
// A relative assetPrefix such as /assets serves the manifest under that
// prefix while routes stay at the basePath. Next adds a rewrite from
// <assetPrefix>/_next/:path+ to <basePath>/_next/:path+ for it; without one,
// the manifest prefix is the basePath.
func NextBuildManifestRouteBasePath(body, manifestPrefix string) string {
	body = unescapeURLChars(body)
	for _, match := range nextManifestAssetPrefixRewriteRegex.FindAllStringSubmatch(body, -1) {
		if match[1] == manifestPrefix {
			return match[2]
		}
	}
	return manifestPrefix
}
