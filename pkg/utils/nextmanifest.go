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
	nextManifestSortedPagesRegex = regexp.MustCompile(`["']?sortedPages["']?\s*:\s*\[([^\]]*)\]`)
	nextManifestQuotedRouteRegex = regexp.MustCompile(`["'](/[^"'\s]*)["']`)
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
// minified function form keep these as string literals. Dynamic routes such
// as /post/[id] are left out, as they need a value to be requested.
func ParseNextBuildManifest(body string) (routes, assets []string) {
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
	for _, list := range nextManifestSortedPagesRegex.FindAllStringSubmatch(body, -1) {
		for _, match := range nextManifestQuotedRouteRegex.FindAllStringSubmatch(list[1], -1) {
			addRoute(match[1])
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
