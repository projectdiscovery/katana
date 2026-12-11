package utils

import (
	"fmt"
	"net/url"
	"strings"
)

// HostHeaders holds headers that go only to requests whose hostname is an
// exact match, so a multi-target crawl can send each target its own session.
type HostHeaders map[string]map[string]string

// ParseHostHeaders parses host=Name: value entries.
func ParseHostHeaders(values []string) (HostHeaders, error) {
	hostHeaders := HostHeaders{}
	for i, value := range values {
		host, header, ok := strings.Cut(value, "=")
		name, headerValue, okHeader := strings.Cut(header, ":")
		host = strings.ToLower(strings.TrimSpace(host))
		name = strings.TrimSpace(name)
		if !ok || !okHeader || host == "" || name == "" || strings.ContainsAny(host, "/:") {
			// the entry is not echoed: it may carry a credential
			return nil, fmt.Errorf("invalid -host-header entry %d, expected host=Name: value", i+1)
		}
		if hostHeaders[host] == nil {
			hostHeaders[host] = map[string]string{}
		}
		headerValue = strings.TrimSpace(headerValue)
		for existing, current := range hostHeaders[host] {
			if strings.EqualFold(existing, name) {
				// several cookie entries for one host all go out
				headerValue = MergeHeaderValue(name, current, headerValue)
				delete(hostHeaders[host], existing)
			}
		}
		hostHeaders[host][name] = headerValue
	}
	return hostHeaders, nil
}

// For returns the headers for rawURL's hostname, or nil.
func (h HostHeaders) For(rawURL string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	return h[strings.ToLower(u.Hostname())]
}

// MergeHeaderValue returns the value to send for name when added is set on
// top of existing. Cookies are joined so the session cookies a site set during
// the crawl are kept, except those with a name added sets again; any other
// header is replaced.
func MergeHeaderValue(name, existing, added string) string {
	if !strings.EqualFold(name, "Cookie") || existing == "" {
		return added
	}
	replaced := map[string]bool{}
	for _, pair := range strings.Split(added, ";") {
		cookieName, _, _ := strings.Cut(pair, "=")
		replaced[strings.TrimSpace(cookieName)] = true
	}
	kept := []string{}
	for _, pair := range strings.Split(existing, ";") {
		cookieName, _, _ := strings.Cut(pair, "=")
		if pair = strings.TrimSpace(pair); pair != "" && !replaced[strings.TrimSpace(cookieName)] {
			kept = append(kept, pair)
		}
	}
	return strings.Join(append(kept, added), "; ")
}
