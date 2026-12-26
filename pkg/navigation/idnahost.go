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
	ascii, err := idna.Lookup.ToASCII(host)
	if err != nil {
		return hostport
	}
	if port == "" {
		return ascii
	}
	return ascii + ":" + port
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
