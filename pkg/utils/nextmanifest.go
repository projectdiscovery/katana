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
	nextManifestRewriteHasParamRegex    = regexp.MustCompile(`\(\?(?:P?(?:<|\\+u003[cC]))([A-Za-z_][A-Za-z0-9_]*)(?:>|\\+u003[eE])|["']?key["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`)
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
// source and destination paths are returned apart from the pages: Next
// writes them with the basePath already in, unless the rewrite opts out of
// it, while page routes leave it out. Dynamic routes such as /post/[id] are
// left out, as they need a value to be requested.
func ParseNextBuildManifest(body string) (routes, rewrites, assets []string) {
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
	// page keys resolve under the basePath and rewrites from the origin, so the
	// same path in both names two URLs
	seenRewrite := map[string]bool{}
	rewriteMatches := nextManifestRewriteRegex.FindAllStringSubmatchIndex(body, -1)
	rewriteEnd := 0
	for i := 0; i < len(rewriteMatches); {
		var hasParams map[string]bool
		var sourceVal string
		rewriteEnd, hasParams, sourceVal = nextManifestRewriteObject(body, rewriteEnd, rewriteMatches[i][0])
		end := i + 1
		for end < len(rewriteMatches) && rewriteMatches[end][0] < rewriteEnd {
			end++
		}
		var sourcePath string
		var sourceParams map[string]bool
		if sourceVal != "" {
			sourcePath = nextManifestRewritePath(sourceVal)
			sourceParams = nextManifestRewriteParamSet(sourcePath)
		}
		for _, match := range rewriteMatches[i:end] {
			key := body[match[2]:match[3]]
			value := nextManifestMatchValue(body, match)
			path := nextManifestRewritePath(value)
			if nextManifestRewriteQueryHasParam(value, sourcePath != "", sourceParams, hasParams) {
				continue
			}
			if strings.Contains(path, "$") && (strings.Contains(value, "://") || (key == "destination" && strings.ContainsAny(sourcePath, ":(*"))) {
				continue
			}
			if !strings.ContainsAny(path, ":(*") && !seenRewrite[value] && !strings.Contains(value, "[") {
				seenRewrite[value] = true
				rewrites = append(rewrites, value)
			}
		}
		i = end
	}
	for _, match := range nextManifestAssetRegex.FindAllStringSubmatch(body, -1) {
		if asset := match[1]; !seen[asset] {
			seen[asset] = true
			assets = append(assets, asset)
		}
	}
	return routes, rewrites, assets
}

// nextManifestRewriteObject returns the end of the rewrite object containing
// pos, the has condition names in that object, and its top-level source value
// (ignoring string contents and nested objects such as has conditions).
// searchFrom is just after the previous rewrite object, so each object is
// scanned once.
func nextManifestRewriteObject(body string, searchFrom, pos int) (int, map[string]bool, string) {
	var stack []int
	i := searchFrom
	for ; i < pos && i < len(body); i++ {
		switch body[i] {
		case '"', '\'', '`':
			i = nextManifestStringEnd(body, i) - 1
		case '{':
			stack = append(stack, i)
		case '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if len(stack) == 0 {
		return pos, nil, ""
	}
	start := stack[len(stack)-1]
	depth := len(stack)
	for ; i < len(body); i++ {
		switch body[i] {
		case '"', '\'', '`':
			i = nextManifestStringEnd(body, i) - 1
		case '{':
			depth++
		case '}':
			depth--
			if depth < len(stack) {
				end := i + 1
				obj := body[start:end]
				return end, nextManifestRewriteHasParams(obj), nextManifestObjectSource(obj)
			}
		}
	}
	obj := body[start:]
	return len(body), nextManifestRewriteHasParams(obj), nextManifestObjectSource(obj)
}

// nextManifestObjectSource scans top-level properties of a single rewrite
// object (starting at '{') and returns its literal "source" string, skipping
// nested objects, arrays, and string contents.
func nextManifestObjectSource(obj string) string {
	depth := 0
	expectKey := true
	for i := 1; i < len(obj); i++ {
		c := obj[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		if depth == 0 && expectKey {
			if c == '}' {
				return ""
			}
			keyStart := i
			var keyEnd int
			if c == '"' || c == '\'' {
				end := nextManifestStringEnd(obj, i)
				keyStart, keyEnd = i+1, end-1
				i = end
			} else {
				for i < len(obj) && obj[i] != ':' && obj[i] != ' ' && obj[i] != '\t' && obj[i] != '\r' && obj[i] != '\n' && obj[i] != '}' {
					i++
				}
				keyEnd = i
			}
			for i < len(obj) && (obj[i] == ' ' || obj[i] == '\t' || obj[i] == '\r' || obj[i] == '\n') {
				i++
			}
			if i >= len(obj) || obj[i] != ':' {
				expectKey = false
				continue
			}
			key := obj[keyStart:keyEnd]
			i++
			for i < len(obj) && (obj[i] == ' ' || obj[i] == '\t' || obj[i] == '\r' || obj[i] == '\n') {
				i++
			}
			if key == "source" && i < len(obj) && (obj[i] == '"' || obj[i] == '\'') {
				end := nextManifestStringEnd(obj, i)
				if end > i+1 {
					return obj[i+1 : end-1]
				}
				return ""
			}
			expectKey = false
			if i >= len(obj) {
				return ""
			}
			i--
			continue
		}
		switch c {
		case '"', '\'', '`':
			i = nextManifestStringEnd(obj, i) - 1
		case '{', '[':
			depth++
		case '}', ']':
			if depth > 0 {
				depth--
			} else if c == '}' {
				return ""
			}
		case ',':
			if depth == 0 {
				expectKey = true
			}
		}
	}
	return ""
}

func nextManifestStringEnd(body string, start int) int {
	quote := body[start]
	for i := start + 1; i < len(body); i++ {
		if body[i] == '\\' {
			i++
			continue
		}
		if body[i] == quote {
			return i + 1
		}
	}
	return len(body)
}

func nextManifestRewriteHasParams(body string) map[string]bool {
	var params map[string]bool
	for _, match := range nextManifestRewriteHasParamRegex.FindAllStringSubmatch(body, -1) {
		for _, name := range match[1:] {
			if name != "" {
				if params == nil {
					params = map[string]bool{}
				}
				params[name] = true
			}
		}
	}
	return params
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
// a :param placeholder named by the source or a has condition. For a hoisted
// source whose pattern is unknown, a colon at a query delimiter or after
// punctuation is treated as a placeholder. A colon in an embedded URL scheme,
// a time value or literal text such as site:example.com is literal.
func nextManifestRewriteQueryHasParam(value string, sourceKnown bool, sourceParams, hasParams map[string]bool) bool {
	start := strings.IndexByte(value, '?')
	if start < 0 {
		return false
	}
	query := value[start+1:]
	if cut := strings.IndexByte(query, '#'); cut >= 0 {
		query = query[:cut]
	}
	for _, match := range nextManifestRewriteParamRegex.FindAllStringSubmatchIndex(query, -1) {
		name := query[match[2]:match[3]]
		if sourceParams[name] || hasParams[name] {
			return true
		}
		if sourceKnown {
			continue
		}
		if match[0] == 0 {
			return true
		}
		prev := query[match[0]-1]
		if prev != '_' && (prev < 'a' || prev > 'z') && (prev < 'A' || prev > 'Z') && (prev < '0' || prev > '9') {
			return true
		}
	}
	return false
}

func nextManifestRewriteParamSet(source string) map[string]bool {
	params := map[string]bool{}
	for _, match := range nextManifestRewriteParamRegex.FindAllStringSubmatch(source, -1) {
		params[match[1]] = true
	}
	return params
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

func nextManifestMatchValue(body string, match []int) string {
	if match[4] >= 0 {
		return body[match[4]:match[5]]
	}
	if match[6] >= 0 {
		return body[match[6]:match[7]]
	}
	return ""
}
