package utils

import (
	"fmt"
	"golang.org/x/net/idna"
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
		// the ASCII form is read before the case is folded: lower casing a name in
		// another script first can turn it into a different name, while folding
		// the ASCII form is what the request's host compares against
		host = strings.ToLower(asciiHostname(strings.TrimSpace(host)))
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
	return h[strings.ToLower(asciiHostname(u.Hostname()))]
}

// asciiHostname returns an internationalized host in the ASCII form the crawl
// requests, and an ASCII host as it is. A -host-header written for a host in its
// own script then reaches the request the crawl makes for it.
func asciiHostname(host string) string {
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			if ascii, err := idna.Lookup.ToASCII(host); err == nil {
				return ascii
			}
			return host
		}
	}
	return host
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
