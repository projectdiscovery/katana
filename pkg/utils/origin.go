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
		CanonicalHost(base.Hostname()) == CanonicalHost(req.Hostname()) &&
		effectivePort(base) == effectivePort(req)
}

// CanonicalHost returns a host name in the form two names are compared in: a
// host name is case insensitive, and a name written as an absolute one carries a
// trailing dot, so "example.com.", "EXAMPLE.com" and "example.com" are one name
// and a request to any of them is a request to the same origin.
//
// It is exported because the same rule is what the headless crawler keys a
// per-host page budget and a per-host rate limit under: one rule, kept in one
// place, so a budget and an origin comparison cannot disagree about which host a
// request belongs to.
func CanonicalHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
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
