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
	for _, value := range values {
		host, header, ok := strings.Cut(value, "=")
		name, headerValue, okHeader := strings.Cut(header, ":")
		host = strings.ToLower(strings.TrimSpace(host))
		name = strings.TrimSpace(name)
		if !ok || !okHeader || host == "" || name == "" || strings.ContainsAny(host, "/:") {
			return nil, fmt.Errorf("invalid host header %q, expected host=Name: value", value)
		}
		if hostHeaders[host] == nil {
			hostHeaders[host] = map[string]string{}
		}
		hostHeaders[host][name] = strings.TrimSpace(headerValue)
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
// the crawl are kept; any other header is replaced.
func MergeHeaderValue(name, existing, added string) string {
	if strings.EqualFold(name, "Cookie") && existing != "" {
		return existing + "; " + added
	}
	return added
}
