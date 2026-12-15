package utils

import (
	"regexp"
	"strings"
)

var (
	// Vite 5.0 and early 5.1 store the list on __vite__mapDeps.viteFileDeps
	viteMapDepsRegex = regexp.MustCompile(`__vite__mapDeps(?:\s*=\s*\([^)]*?\.f|\.viteFileDeps)\s*=\s*\[([^\]]*)\]`)
	viteDepRegex     = regexp.MustCompile(`"([^"\\]+)"|'([^'\\]+)'`)
)

// ViteMapDeps returns the files a Vite bundle lists in __vite__mapDeps, the
// chunks and styles its dynamic imports preload, and the byte spans of those
// lists in body. An entry that starts with ./ or ../ is relative to the
// bundle, any other to the app base.
func ViteMapDeps(body string) (deps []string, spans [][2]int) {
	if !strings.Contains(body, "__vite__mapDeps") {
		return nil, nil
	}
	for _, loc := range viteMapDepsRegex.FindAllStringSubmatchIndex(body, -1) {
		spans = append(spans, [2]int{loc[2], loc[3]})
		// decoded first, as an entry the extractor skipped would still be blanked
		for _, match := range viteDepRegex.FindAllStringSubmatch(unescapeURLChars(body[loc[2]:loc[3]]), -1) {
			deps = append(deps, match[1]+match[2])
		}
	}
	return deps, spans
}

// IsBaseRelativeViteDep reports whether a __vite__mapDeps entry is relative
// to the app base rather than to the bundle that lists it.
func IsBaseRelativeViteDep(dep string) bool {
	return !strings.HasPrefix(dep, "./") && !strings.HasPrefix(dep, "../") && !strings.Contains(dep, "://") && !strings.HasPrefix(dep, "/")
}
