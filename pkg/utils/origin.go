package utils

import (
	"net/url"
	"strconv"
	"strings"
)

// SameOrigin reports whether two URLs share scheme, hostname and effective
// port (http and ws default to 80, https and wss to 443 when the port is
// omitted).
func SameOrigin(baseURL, reqURL string) bool {
	base, err := url.Parse(baseURL)
	if err != nil || base.Hostname() == "" || base.Scheme == "" {
		return false
	}
	req, err := url.Parse(reqURL)
	if err != nil || req.Hostname() == "" || req.Scheme == "" {
		return false
	}
	return strings.EqualFold(base.Scheme, req.Scheme) &&
		strings.EqualFold(canonicalHost(base.Hostname()), canonicalHost(req.Hostname())) &&
		effectivePort(base) == effectivePort(req)
}

// canonicalHost is a host name in the form two names are compared in: a host
// name is case insensitive, and a name written as an absolute one carries a
// trailing dot, so "example.com." and "example.com" are one name and a request
// to either is a request to the same origin.
func canonicalHost(host string) string {
	return strings.TrimSuffix(host, ".")
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		if n, err := strconv.ParseUint(p, 10, 16); err == nil {
			return strconv.FormatUint(n, 10)
		}
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	default:
		return ""
	}
}
