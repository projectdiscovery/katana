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
		host = canonicalHostName(strings.TrimSpace(host))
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

// canonicalHostName is the name a -host-header entry is kept and looked up
// under. A host name is case insensitive, and a name written as an absolute one
// carries a trailing dot: the same target reached that way has to get the
// headers its entry was written for, or an authenticated crawl silently loses
// its session on those pages.
func canonicalHostName(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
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
	return h[canonicalHostName(u.Hostname())]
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

// WithHostHeaders returns extra with the -host-header values for the request
// on top. Cookie values are merged across existing, extra, and host so site
// cookies already on the request are preserved even when extra also carries
// Cookie.
func WithHostHeaders(extra, host, existing map[string]string) map[string]string {
	if len(host) == 0 {
		return extra
	}
	merged := make(map[string]string, len(extra)+len(host))
	for k, v := range extra {
		merged[k] = v
	}
	for k, v := range host {
		current := ""
		for name, value := range existing {
			if strings.EqualFold(name, k) {
				current = value
				break
			}
		}
		for name, value := range merged {
			if strings.EqualFold(name, k) {
				current = MergeHeaderValue(k, current, value)
				delete(merged, name)
			}
		}
		merged[k] = MergeHeaderValue(k, current, v)
	}
	return merged
}
