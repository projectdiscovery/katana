package utils

import "net/url"

// ProxyCredentials holds the userinfo of a proxy URL.
type ProxyCredentials struct {
	Username string
	Password string
}

// ParseProxyCredentials extracts the credentials from a proxy URL. It returns
// nil when the URL carries no userinfo.
func ParseProxyCredentials(rawProxy string) *ProxyCredentials {
	if rawProxy == "" {
		return nil
	}
	u, err := url.Parse(rawProxy)
	if err != nil || u.User == nil {
		return nil
	}
	username := u.User.Username()
	password, hasPassword := u.User.Password()
	if username == "" && !hasPassword {
		return nil
	}
	return &ProxyCredentials{Username: username, Password: password}
}

// StripProxyUserinfo returns the proxy URL without userinfo. Chrome ignores
// credentials embedded in --proxy-server and Target.createBrowserContext, and
// the launcher flag would expose them in the browser's command line; proxy
// authentication is answered through the Fetch auth challenge instead.
func StripProxyUserinfo(rawProxy string) string {
	u, err := url.Parse(rawProxy)
	if err != nil || u.User == nil {
		return rawProxy
	}
	u.User = nil
	return u.String()
}
