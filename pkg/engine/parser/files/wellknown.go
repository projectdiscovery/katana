package files

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/retryablehttp-go"
)

// maxWellKnownSize caps how much of a well-known file is read; these are
// small JSON documents.
const maxWellKnownSize = 1 << 20

const appleAppSiteAssociation = "apple-app-site-association"

// wellKnownFiles are the /.well-known/ files that list endpoints of the site:
// OpenID Connect and OAuth server metadata (RFC 8414), and the files that tie
// iOS and Android apps to the site's URLs.
var wellKnownFiles = []string{
	"openid-configuration",
	"oauth-authorization-server",
	appleAppSiteAssociation,
	"assetlinks.json",
}

type wellKnownCrawler struct {
	httpclient  *retryablehttp.Client
	scope       ScopeValidator
	maxBodySize int
	hooks       *requestHooks
	limit       *requestLimit
	cache       *bodyCache
}

// Visit fetches the well-known files at the origin of URL and returns a
// request for every endpoint they list.
func (w *wellKnownCrawler) Visit(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	for _, name := range wellKnownFiles {
		file, err := fetchRootFile(ctx, w.httpclient, w.scope, w.hooks, w.limit, w.cache, URL, "/.well-known/"+name, sizeLimit(w.maxBodySize, maxWellKnownSize))
		if err != nil {
			return navigationRequests, err
		}
		if file == nil {
			continue
		}
		for _, endpoint := range wellKnownEndpoints(name, file.body) {
			navigationRequests = append(navigationRequests, file.request(endpoint, "wellknown"))
		}
	}
	return navigationRequests, nil
}

// wellKnownEndpoints returns the endpoints listed in a well-known file, or nil
// when it is not JSON, such as a soft 404 page.
func wellKnownEndpoints(name string, body []byte) []string {
	var doc any
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	if name == appleAppSiteAssociation {
		return appLinkPaths(doc)
	}
	return absoluteURLs(doc)
}

// absoluteURLs returns every http(s) URL among the string values of doc, such
// as the authorization, token and JWKS endpoints of OpenID and OAuth metadata
// or the site targets of assetlinks.json. Object keys are walked in order so
// the result does not depend on map iteration.
func absoluteURLs(doc any) []string {
	var urls []string
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			if isAbsoluteHTTPURL(v) && !slices.Contains(urls, v) {
				urls = append(urls, v)
			}
		case []any:
			for _, item := range v {
				walk(item)
			}
		case map[string]any:
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			slices.Sort(keys)
			for _, key := range keys {
				walk(v[key])
			}
		}
	}
	walk(doc)
	return urls
}

func isAbsoluteHTTPURL(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Host == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return scheme == "http" || scheme == "https"
}

// appLinkPaths returns the paths an apple-app-site-association file opens in
// the app: "paths" of the older format and the "/" of each component of the
// newer one. Excluded entries ("NOT " paths and exclude components) are
// skipped. A path is a pattern where "*" and "?" are wildcards, so it is cut
// before the first one, like a robots.txt rule.
func appLinkPaths(doc any) []string {
	root, _ := doc.(map[string]any)
	applinks, _ := root["applinks"].(map[string]any)
	var details []any
	switch d := applinks["details"].(type) {
	case []any:
		details = d
	case map[string]any:
		// the first format keyed details by app ID
		keys := make([]string, 0, len(d))
		for key := range d {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			details = append(details, d[key])
		}
	}

	var paths []string
	add := func(pattern string) {
		if i := strings.IndexAny(pattern, "*?"); i >= 0 {
			pattern = pattern[:i]
		}
		pattern = strings.TrimSpace(pattern)
		if strings.HasPrefix(pattern, "/") && !slices.Contains(paths, pattern) {
			paths = append(paths, pattern)
		}
	}
	for _, item := range details {
		detail, _ := item.(map[string]any)
		patterns, _ := detail["paths"].([]any)
		for _, p := range patterns {
			if p, ok := p.(string); ok && !strings.HasPrefix(p, "NOT ") {
				add(p)
			}
		}
		components, _ := detail["components"].([]any)
		for _, c := range components {
			component, _ := c.(map[string]any)
			if excluded, _ := component["exclude"].(bool); excluded {
				continue
			}
			if p, ok := component["/"].(string); ok {
				add(p)
			}
		}
	}
	return paths
}
