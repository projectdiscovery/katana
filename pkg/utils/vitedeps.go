package utils

import (
	"regexp"
	"strings"
)

var (
	viteMapDepsRegex = regexp.MustCompile(`__vite__mapDeps\s*=\s*\([^)]*?\.f\s*=\s*\[([^\]]*)\]`)
	viteDepRegex     = regexp.MustCompile(`"([^"\\]+)"|'([^'\\]+)'`)
)

// ViteMapDeps returns the files a Vite bundle lists in __vite__mapDeps, the
// chunks and styles its dynamic imports preload. An entry that starts with
// ./ or ../ is relative to the bundle, any other to the app base.
func ViteMapDeps(body string) (deps []string) {
	if !strings.Contains(body, "__vite__mapDeps") {
		return nil
	}
	for _, list := range viteMapDepsRegex.FindAllStringSubmatch(body, -1) {
		for _, match := range viteDepRegex.FindAllStringSubmatch(list[1], -1) {
			deps = append(deps, match[1]+match[2])
		}
	}
	return deps
}

// IsBaseRelativeViteDep reports whether a __vite__mapDeps entry is relative
// to the app base rather than to the bundle that lists it.
func IsBaseRelativeViteDep(dep string) bool {
	return !strings.HasPrefix(dep, "./") && !strings.HasPrefix(dep, "../") && !strings.Contains(dep, "://") && !strings.HasPrefix(dep, "/")
}
