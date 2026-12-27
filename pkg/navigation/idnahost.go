package navigation

import (
	"strings"

	"golang.org/x/net/idna"
)

// AsciiHostPort returns hostport with an internationalized host written in its
// ASCII form, the punycode form a browser requests and a resolver can look up.
// The port, if any, is kept, and a host that is already ASCII, an address
// literal, or a name that cannot be converted comes back as it was.
func AsciiHostPort(hostport string) string {
	if isASCIIString(hostport) {
		return hostport
	}
	host, port := hostport, ""
	if strings.HasPrefix(hostport, "[") {
		// an address literal is not a name and has no ASCII form to convert to
		return hostport
	}
	if i := strings.LastIndexByte(hostport, ':'); i != -1 {
		host, port = hostport[:i], hostport[i+1:]
	}
	if isASCIIString(host) {
		return hostport
	}
	ascii := asciiHostname(host)
	if ascii == host {
		return hostport
	}
	if port == "" {
		return ascii
	}
	return ascii + ":" + port
}

// asciiHostname returns host with every label it can read written in its ASCII
// form, and the labels it cannot read kept as they are. The labels are read one
// at a time, as they are in UnicodeHostname: a name that carries one label a
// strict lookup refuses, such as a subdomain with an underscore, still has its
// other labels converted, which is what a browser does with it.
func asciiHostname(host string) string {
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

// UnicodeHostname returns host in the form its own script writes it, when it is
// an ASCII name that has one, and unchanged when it is not or cannot be read.
//
// The labels are read one at a time: a name that carries one label a strict
// lookup refuses, such as a subdomain with an underscore, still has its other
// labels read in their own script, and the label that cannot be read is kept as
// it is.
func UnicodeHostname(host string) string {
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

// isASCIIString reports whether every byte of s is ASCII.
func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
