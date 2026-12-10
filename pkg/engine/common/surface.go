package common

import (
	"mime"
	"mime/multipart"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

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

	// stalled is set when the crawl was stopped because the surface was
	// exhausted. It lives here so that the session copies the hybrid browser
	// agents work on share it.
	stalled atomic.Bool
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
	for _, name := range bodyParamNames(nr) {
		keys = append(keys, "param:"+name)
	}
	if nr.Tag == "form" || (nr.Method != "" && nr.Method != "GET") {
		keys = append(keys, "form:"+strings.ToUpper(nr.Method)+" "+base)
	}
	return keys
}

// bodyParamNames returns the names of the fields of the body of a request,
// read as its content type says: a multipart body by its boundary, any other
// as a query string.
func bodyParamNames(nr *navigation.Request) []string {
	if nr.Body == "" {
		return nil
	}
	var contentType string
	for name, value := range nr.Headers {
		if strings.EqualFold(name, "Content-Type") {
			contentType = value
		}
	}
	mediaType, params := "", map[string]string{}
	if parsed, parsedParams, err := mime.ParseMediaType(contentType); err == nil {
		mediaType, params = parsed, parsedParams
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		var names []string
		reader := multipart.NewReader(strings.NewReader(nr.Body), params["boundary"])
		for {
			part, err := reader.NextPart()
			if err != nil {
				break
			}
			if name := part.FormName(); name != "" {
				names = append(names, name)
			}
		}
		return names
	}
	if mediaType != "" && mediaType != "application/x-www-form-urlencoded" && mediaType != "text/plain" {
		// a JSON, XML or binary body carries a document, not fields: reading it
		// as a query string made the whole payload one parameter, so every
		// distinct payload looked like new surface and -stale-pages never stopped
		return nil
	}
	return formFieldNames(nr.Body)
}

// formFieldNames returns the field names of a form body. A urlencoded body is
// read as a query string; a text/plain body is one name=value pair per line, and
// the builder writes a urlencoded body under that content type too, so both
// readings are taken.
func formFieldNames(body string) []string {
	names := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)
	add := func(name string) {
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	if values, err := url.ParseQuery(body); err == nil {
		for name := range values {
			add(name)
		}
	}
	for _, line := range strings.Split(body, "\n") {
		name, _, found := strings.Cut(strings.TrimSuffix(line, "\r"), "=")
		if !found {
			continue
		}
		add(strings.TrimSpace(name))
	}
	return names
}

// Add records requests found while the current page was visited. Growth they
// bring counts for the page about to be observed, which Observe then does not
// take for a stale one.
func (t *surfaceTracker) Add(found []*navigation.Request, inScope func(*navigation.Request) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.record(found, inScope, t.pages+1)
}

func (t *surfaceTracker) record(found []*navigation.Request, inScope func(*navigation.Request) bool, page int) {
	for _, nr := range found {
		if inScope != nil && !inScope(nr) {
			continue
		}
		for _, key := range surfaceKeys(nr) {
			if _, ok := t.seen[key]; !ok {
				t.seen[key] = struct{}{}
				t.lastGrowth = page
			}
		}
	}
}

// Observe records one parsed page and the requests found on it. inScope
// filters out links that the crawl would not follow, which are not surface of
// the target. It reports whether the crawl is exhausted.
func (t *surfaceTracker) Observe(found []*navigation.Request, inScope func(*navigation.Request) bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.pages++
	t.record(found, inScope, t.pages)
	return t.pages-t.lastGrowth >= t.limit
}
