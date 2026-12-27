package scope

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"

	"golang.org/x/net/idna"
)

// Manager manages scope for crawling process
type Manager struct {
	inScope           []*regexp.Regexp
	outOfScope        []*regexp.Regexp
	noScope           bool
	fieldScope        dnsScopeField
	fieldScopePattern *regexp.Regexp
}

type dnsScopeField int

const (
	dnDnsScopeField dnsScopeField = iota + 1
	rdnDnsScopeField
	fqdnDNSScopeField
	customDNSScopeField
)

var stringToDNSScopeField = map[string]dnsScopeField{
	"dn":   dnDnsScopeField,
	"rdn":  rdnDnsScopeField,
	"fqdn": fqdnDNSScopeField,
}

// NewManager returns a new scope manager for crawling
func NewManager(inScope, outOfScope []string, fieldScope string, noScope bool) (*Manager, error) {
	manager := &Manager{
		noScope: noScope,
	}

	if scopeValue, ok := stringToDNSScopeField[fieldScope]; !ok {
		manager.fieldScope = customDNSScopeField
		if compiled, err := regexp.Compile(fieldScope); err != nil {
			return nil, fmt.Errorf("could not compile regex %s: %s", fieldScope, err)
		} else {
			manager.fieldScopePattern = compiled
		}
	} else {
		manager.fieldScope = scopeValue
	}
	for _, regex := range inScope {
		if compiled, err := regexp.Compile(regex); err != nil {
			return nil, fmt.Errorf("could not compile regex %s: %s", regex, err)
		} else {
			manager.inScope = append(manager.inScope, compiled)
		}
	}
	for _, regex := range outOfScope {
		if compiled, err := regexp.Compile(regex); err != nil {
			return nil, fmt.Errorf("could not compile regex %s: %s", regex, err)
		} else {
			manager.outOfScope = append(manager.outOfScope, compiled)
		}
	}
	return manager, nil
}

// Validate returns true if the URL matches scope rules.
// When noScope is true, DNS validation is skipped but URL-based scope rules still apply.
func (m *Manager) Validate(URL *url.URL, rootHostname string) (bool, error) {
	if !m.noScope {
		// Only validate DNS if scope is enabled
		hostname := URL.Hostname()
		dnsValidated, err := m.validateDNS(hostname, rootHostname)
		if err != nil || !dnsValidated {
			return false, err
		}
	}

	if len(m.inScope) > 0 || len(m.outOfScope) > 0 {
		urlValidated, err := m.validateURL(URL)
		if err != nil || !urlValidated {
			return false, err
		}
	}

	return true, nil
}

// defaultPort returns the port a scheme uses when the URL writes none.
func defaultPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	case "ftp":
		return "21"
	}
	return ""
}

// validateURL checks whether the given spellings of a URL match the configured inScope and outOfScope patterns.
// It returns true if the URL is allowed (matches inScope and doesn't match outOfScope),
// false if rejected, and an error if pattern matching fails.
// When both inScope and outOfScope are empty, it returns true with no error.
func (m *Manager) validateURL(u *url.URL) (bool, error) {
	// a rule can be written in a host's own script while the crawl requests that
	// host in ASCII, or the other way round: the rules are asked about the url
	// in each spelling of its host
	candidates := urlSpellings(u)
	// a rule can name the port the URL leaves out, and the request goes to that
	// port: match the URL with the scheme's default port as well
	if u.Port() == "" && u.Hostname() != "" {
		if port := defaultPort(u.Scheme); port != "" {
			withPort := *u
			withPort.Host = net.JoinHostPort(u.Hostname(), port)
			candidates = append(candidates, urlSpellings(&withPort)...)
		}
	}
	for _, item := range m.outOfScope {
		for _, candidate := range candidates {
			if item.MatchString(candidate) {
				return false, nil
			}
		}
	}
	if len(m.inScope) == 0 {
		return true, nil
	}

	for _, item := range m.inScope {
		for _, candidate := range candidates {
			if item.MatchString(candidate) {
				return true, nil
			}
		}
	}
	return false, nil
}

// urlSpellings returns the url as written, and with its host in its own script
// and in ASCII when those differ, because a rule can be written in any of them.
// The other spellings are built from the url's parts: the url's own string
// escapes a host that is not ASCII, so a rule written in that host's own script
// would never see it there.
func urlSpellings(u *url.URL) []string {
	written := u.String()
	spellings := []string{written}
	// the host is read as url.Parse left it: that is the host the request goes
	// to, already decoded once. Unescaping it again would turn an encoded
	// delimiter in the host into a real one, and a rule anchored to the target's
	// host would then accept a name under another host as a path on the target.
	host := u.Hostname()
	others := []string{host}
	for _, other := range []string{unicodeHostname(host), asciiHostname(host)} {
		if other != host {
			others = append(others, other)
		}
	}
	seen := map[string]struct{}{written: {}}
	for _, other := range others {
		var candidate strings.Builder
		candidate.WriteString(u.Scheme)
		candidate.WriteString("://")
		if u.User != nil {
			candidate.WriteString(u.User.String())
			candidate.WriteString("@")
		}
		if port := u.Port(); port != "" {
			candidate.WriteString(net.JoinHostPort(other, port))
		} else {
			// an IPv6 literal is written in brackets, and Hostname returns it
			// without them: a candidate built from the bare address would not be
			// a url at all
			if strings.Contains(other, ":") {
				candidate.WriteString("[" + other + "]")
			} else {
				candidate.WriteString(other)
			}
			// an explicit empty port is part of the url as written
			if strings.HasSuffix(u.Host, ":") {
				candidate.WriteString(":")
			}
		}
		candidate.WriteString(u.EscapedPath())
		// an explicitly empty query is part of the url as written
		if u.ForceQuery || u.RawQuery != "" {
			candidate.WriteString("?")
			candidate.WriteString(u.RawQuery)
		}
		if fragment := u.EscapedFragment(); fragment != "" {
			candidate.WriteString("#")
			candidate.WriteString(fragment)
		}
		spelling := candidate.String()
		if _, ok := seen[spelling]; ok {
			continue
		}
		seen[spelling] = struct{}{}
		spellings = append(spellings, spelling)
	}
	return spellings
}

// unicodeHostname returns host in the form its own script writes it, reading the
// labels one at a time so a label a strict lookup refuses keeps the rest of the
// name readable, and unchanged when no label has another form.
func unicodeHostname(host string) string {
	labels := strings.Split(host, ".")
	changed := false
	for i, label := range labels {
		unicode, err := idna.Lookup.ToUnicode(label)
		if err != nil || unicode == label {
			continue
		}
		labels[i] = unicode
		changed = true
	}
	if !changed {
		return host
	}
	return strings.Join(labels, ".")
}

// asciiHostname returns host in its ASCII form when it is an internationalized
// name, and unchanged when it is already ASCII or cannot be converted. The
// labels are read one at a time, so a label a strict lookup refuses, such as one
// with an underscore, does not stop the labels that can be converted.
func asciiHostname(host string) string {
	if !strings.ContainsFunc(host, func(r rune) bool { return r > 0x7f }) {
		return host
	}
	labels := strings.Split(host, ".")
	changed := false
	for i, label := range labels {
		ascii, err := idna.Lookup.ToASCII(label)
		if err != nil || ascii == label {
			continue
		}
		labels[i] = ascii
		changed = true
	}
	if !changed {
		return host
	}
	return strings.Join(labels, ".")
}

// validateDNS performs DNS-based scope validation by checking if the URL's hostname
// matches the configured host-based scope rules. It returns true if the hostname
// is within scope, false if out of scope, and an error if DNS resolution or
// validation fails.
func (m *Manager) validateDNS(hostname, rootHostname string) (bool, error) {
	// a custom regex keeps seeing the hostname as written, trailing dot included
	originalHostname := hostname
	// a trailing dot marks the root of the DNS tree: example.com. is example.com
	hostname = strings.TrimSuffix(hostname, ".")
	rootHostname = strings.TrimSuffix(rootHostname, ".")
	// an internationalized name and its ASCII form are one host, and only the
	// ASCII form is looked up: a seed and a link to it can be written either way,
	// so the two spellings have to be in scope for each other
	hostname = strings.TrimSuffix(asciiHostname(hostname), ".")
	rootHostname = strings.TrimSuffix(asciiHostname(rootHostname), ".")
	// netip parses zoned IPv6 literals, which net.ParseIP rejects, so the host
	// of http://[::1%25.example.com]/ is the address ::1, not a name under
	// example.com. An IP has no domain name: an IP host or root matches only
	// the same address.
	hostAddr, hostIsIP := parseIPAddr(hostname)
	if m.fieldScope == customDNSScopeField {
		// Match custom regexes against the original hostname (preserving any
		// trailing dot), but strip any IPv6 zone identifier so a crafted zone
		// like [::1%25.example.com] cannot spoof a domain match.
		target := originalHostname
		if hostIsIP && hostAddr.Zone() != "" {
			// Drop only the zone suffix so the host text stays as written,
			// keeping its case, expanded form, and any trailing dot.
			target = strings.TrimSuffix(hostname, "%"+hostAddr.Zone())
			if strings.HasSuffix(originalHostname, ".") {
				target += "."
			}
		}
		return m.fieldScopePattern.MatchString(target), nil
	}
	rootAddr, rootIsIP := parseIPAddr(rootHostname)
	if hostIsIP || rootIsIP {
		if !hostIsIP || !rootIsIP {
			return false, nil
		}
		return hostAddr.Zone() == rootAddr.Zone() && hostAddr.WithZone("").Unmap() == rootAddr.WithZone("").Unmap(), nil
	}
	if m.fieldScope == fqdnDNSScopeField {
		matched := strings.EqualFold(hostname, rootHostname)
		return matched, nil
	}

	rdn, dn, err := getDomainRDNandRDN(rootHostname)
	if err != nil {
		return false, err
	}
	switch m.fieldScope {
	case dnDnsScopeField:
		// a root without a public suffix (localhost) has no keyword, and an
		// empty keyword would match every host
		if dn == "" {
			return matchesDomainOrSubdomain(hostname, rdn), nil
		}
		// dn is a domain-name keyword scope (see the -field-scope docs): any host
		// whose name contains the keyword is in scope. DNS is case-insensitive, so
		// compare without regard to case (the fqdn path above already uses EqualFold).
		// the keyword is read in the name's own script: bücher.de contains bücher,
		// while its ASCII form xn--bcher-kva.de does not
		return strings.Contains(strings.ToLower(unicodeHostname(hostname)), strings.ToLower(unicodeHostname(dn))), nil
	case rdnDnsScopeField:
		// Match the registrable domain itself or any of its subdomains. A label
		// boundary is required so look-alike domains that merely share the root as
		// a string suffix (e.g. evilexample.com vs example.com) are not in scope.
		return matchesDomainOrSubdomain(hostname, rdn), nil
	}
	return false, nil
}

func parseIPAddr(host string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

// matchesDomainOrSubdomain reports whether host equals domain or is one of its
// subdomains (i.e. host ends with "."+domain). Matching is case-insensitive
// because DNS labels are case-insensitive. Requiring the leading dot enforces a
// label boundary, so look-alike hosts that only share domain as a raw string
// suffix (e.g. evilexample.com vs example.com) are not considered in scope.
func matchesDomainOrSubdomain(host, domain string) bool {
	host = strings.ToLower(host)
	domain = strings.ToLower(domain)
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// getDomainRDNandRDN extracts and returns the root domain name (RDN) and the
// effective top-level domain plus one label (eTLD+1) from the given hostname.
// It returns empty strings and an error if the hostname cannot be parsed.
func getDomainRDNandRDN(domain string) (string, string, error) {
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return "", "", fmt.Errorf("publicsuffix: empty label in domain %q", domain)
	}
	// the public suffix list is lowercase: with "Example.Co.UK" the suffix comes
	// out as "UK", and the root domain widens to "Co.UK"
	domain = strings.ToLower(domain)
	suffix, _ := publicsuffix.PublicSuffix(domain)
	if len(domain) <= len(suffix) {
		return domain, "", nil
	}
	i := len(domain) - len(suffix) - 1
	if domain[i] != '.' {
		return domain, "", nil
	}
	return domain[1+strings.LastIndex(domain[:i], "."):], domain[1+strings.LastIndex(domain[:i], ".") : len(domain)-len(suffix)-1], nil
}
