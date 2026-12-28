package navigation

import (
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
)

// normalizeURLHost converts a URL's internationalized hostname to its ASCII
// (punycode) form so DNS, scope checks and deduplication all see one spelling.
func normalizeURLHost(u *url.URL) {
	if u == nil || u.Hostname() == "" {
		return
	}
	hostname := u.Hostname()
	if net.ParseIP(hostname) != nil {
		return
	}
	ascii, err := idna.Lookup.ToASCII(hostname)
	if err != nil || ascii == hostname {
		return
	}
	if port := u.Port(); port != "" {
		u.Host = net.JoinHostPort(ascii, port)
	} else {
		u.Host = ascii
	}
}

// NormalizeURLHost returns raw with an internationalized host converted to
// ASCII while preserving the scheme presence and the rest of the URL.
func NormalizeURLHost(raw string) string {
	hadScheme := strings.Contains(raw, "://")
	candidate := raw
	if !hadScheme {
		candidate = "https://" + raw
	}
	u, err := url.Parse(candidate)
	if err != nil || u.Host == "" {
		return raw
	}
	before := u.Host
	normalizeURLHost(u)
	if u.Host == before {
		return raw
	}
	out := u.String()
	if !hadScheme {
		out = strings.TrimPrefix(out, "https://")
	}
	return out
}
