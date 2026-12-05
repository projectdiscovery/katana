package common

import (
	"net/url"
	"strings"
	"sync"

	"github.com/projectdiscovery/katana/pkg/navigation"
)

// surfaceTracker decides when a crawl has stopped finding anything new.
//
// The surface of a target is the set of paths, query parameter names and
// forms (method plus path) found so far. Every parsed page is counted, and a
// page that adds nothing to the surface is a stale page. The crawl is
// exhausted once the last limit pages added nothing.
type surfaceTracker struct {
	limit int

	mu         sync.Mutex
	seen       map[string]struct{}
	pages      int
	lastGrowth int
}

func newSurfaceTracker(limit int) *surfaceTracker {
	return &surfaceTracker{limit: limit, seen: make(map[string]struct{})}
}

// surfaceKeys returns the surface elements named by a navigation request.
func surfaceKeys(nr *navigation.Request) []string {
	u, err := url.Parse(nr.URL)
	if err != nil || u.Host == "" {
		return nil
	}
	base := strings.ToLower(u.Host) + u.Path
	keys := []string{"path:" + base}
	for name := range u.Query() {
		keys = append(keys, "param:"+name)
	}
	if nr.Body != "" {
		if body, err := url.ParseQuery(nr.Body); err == nil {
			for name := range body {
				keys = append(keys, "param:"+name)
			}
		}
	}
	if nr.Tag == "form" || (nr.Method != "" && nr.Method != "GET") {
		keys = append(keys, "form:"+strings.ToUpper(nr.Method)+" "+base)
	}
	return keys
}

// Observe records one parsed page and the requests found on it. inScope
// filters out links that the crawl would not follow, which are not surface of
// the target. It reports whether the crawl is exhausted.
func (t *surfaceTracker) Observe(found []*navigation.Request, inScope func(*navigation.Request) bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.pages++
	for _, nr := range found {
		if inScope != nil && !inScope(nr) {
			continue
		}
		for _, key := range surfaceKeys(nr) {
			if _, ok := t.seen[key]; !ok {
				t.seen[key] = struct{}{}
				t.lastGrowth = t.pages
			}
		}
	}
	return t.pages-t.lastGrowth >= t.limit
}
