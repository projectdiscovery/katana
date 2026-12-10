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

// bodyParamNames returns the names of the fields of the body of a request. A
// multipart body is read by its boundary. A body that opens like a JSON object
// or array is a document and names no parameter: fetch() sends JSON.stringify
// output as text/plain, and reading it as a query string made the whole payload
// one parameter, so every distinct payload looked like new surface and
// -stale-pages never stopped. Any other body is read as fields, whatever its
// content type says: a generated form keeps the raw enctype while the builder
// url-encodes its body.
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
	// a generated form always url-encodes its body, and ParamEncode leaves a
	// name's brackets unescaped, so a form whose first control is [foo] opens
	// with [ and is still a form
	if nr.Tag != "form" {
		if document := strings.TrimLeft(nr.Body, " \t\r\n\f"); strings.HasPrefix(document, "{") || strings.HasPrefix(document, "[") {
			return nil
		}
	}
	return formFieldNames(nr.Body)
}

// formFieldNames returns the field names of a form body, read both as a
// urlencoded body, which is what the builder writes, and as the one name=value
// pair per line that text/plain asks for. A segment without an equals sign is
// not a field, so a document body names nothing. Names are unescaped in both
// readings, so a+b=1 is the one field "a b" either way.
func formFieldNames(body string) []string {
	names := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if unescaped, err := url.QueryUnescape(name); err == nil {
			name = unescaped
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	for _, segment := range strings.FieldsFunc(body, func(r rune) bool { return r == '&' || r == '\n' }) {
		if name, _, found := strings.Cut(segment, "="); found {
			add(name)
		}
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
