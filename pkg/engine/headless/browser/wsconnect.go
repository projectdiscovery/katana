package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/cdp"
)

var (
	wsPortOnly  = regexp.MustCompile(`^:?(\d+)$`)
	wsHasScheme = regexp.MustCompile(`^\w+://`)
)

// ParseChromeWSHeaders converts "Name: Value" lines (as given to
// -chrome-ws-header) into an http.Header. Empty lines are skipped.
func ParseChromeWSHeaders(lines []string) (http.Header, error) {
	if len(lines) == 0 {
		return nil, nil
	}
	header := make(http.Header)
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, fmt.Errorf("invalid chrome websocket header %q, expected \"Name: Value\"", RedactHeaderLine(line))
		}
		value = strings.TrimSpace(value)
		if !validHeaderName(name) || !validHeaderValue(value) {
			return nil, fmt.Errorf("invalid chrome websocket header %q, expected \"Name: Value\"", RedactHeaderLine(line))
		}
		header.Add(name, value)
	}
	return header, nil
}

// validHeaderName reports whether name is an HTTP token, so it cannot carry
// whitespace, separators or control characters into a request.
func validHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// validHeaderValue rejects control characters (other than tab) in a value.
func validHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		if c := value[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// RedactHeaderLine hides the value of a "Name: Value" header so credentials
// do not end up in logs or error messages.
func RedactHeaderLine(line string) string {
	name, _, ok := strings.Cut(line, ":")
	if !ok {
		return "<redacted>"
	}
	return strings.TrimSpace(name) + ": <redacted>"
}

// resolveWSURL asks the browser's /json/version endpoint for its websocket
// debugger URL, sending header on the request. It accepts the same inputs as
// rod's launcher.ResolveURL ("9222", "host:9222", ws://, wss://, http://,
// https://) and keeps the host the user gave, since a remote provider may
// report an internal one.
func resolveWSURL(ctx context.Context, raw string, header http.Header) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		raw = "9222"
	}
	raw = wsPortOnly.ReplaceAllString(raw, "127.0.0.1:$1")
	if !wsHasScheme.MatchString(raw) {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	switch parsed.Scheme {
	case "ws":
		parsed.Scheme = "http"
	case "wss":
		parsed.Scheme = "https"
	}
	parsed.Path = "/json/version"

	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return "", err
	}
	hostSet := false
	for name, values := range header {
		for _, v := range values {
			// net/http sends req.Host, not a Host entry in req.Header. Only the
			// first value is used, as for the websocket handshake.
			if strings.EqualFold(name, "Host") {
				if !hostSet {
					req.Host = v
					hostSet = true
				}
				continue
			}
			req.Header.Add(name, v)
		}
	}
	// Custom headers may carry credentials, so never follow a redirect to
	// another origin.
	client := &http.Client{CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("stopped after 10 redirects")
		}
		if r.URL.Scheme != via[0].URL.Scheme || r.URL.Host != via[0].URL.Host {
			return fmt.Errorf("refusing to follow a redirect to another origin")
		}
		// net/http keeps a custom Host only across relative redirects
		r.Host = via[0].Host
		return nil
	}}
	res, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("cdp version endpoint returned %s", res.Status)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var version struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.Unmarshal(data, &version); err != nil {
		return "", fmt.Errorf("could not read the cdp version response: %w", err)
	}
	if version.WebSocketDebuggerURL == "" {
		return "", fmt.Errorf("cdp version response has no webSocketDebuggerUrl")
	}
	ws, err := url.Parse(version.WebSocketDebuggerURL)
	if err != nil {
		return "", err
	}
	ws.Host = parsed.Host
	// a TLS endpoint has to be reached over wss, whatever the provider reports
	if parsed.Scheme == "https" {
		ws.Scheme = "wss"
	}
	return ws.String(), nil
}

// directWSURL returns raw unchanged when it is a ws:// or wss:// endpoint with
// a path of its own (for example a provider URL with a session path or token
// in the query), so it is connected to as given. It returns "" for anything
// that still needs /json/version discovery.
func directWSURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "ws" && parsed.Scheme != "wss") {
		return "", nil
	}
	if parsed.Path == "" || parsed.Path == "/" {
		return "", nil
	}
	return raw, nil
}

// connectWithHeaders attaches rod to an existing browser, sending header on
// both the discovery request and the websocket handshake.
func connectWithHeaders(ctx context.Context, raw string, header http.Header) (*rod.Browser, error) {
	wsURL, err := directWSURL(raw)
	if err != nil {
		return nil, err
	}
	if wsURL == "" {
		wsURL, err = resolveWSURL(ctx, raw, header)
		if err != nil {
			return nil, err
		}
	}
	client, err := cdp.StartWithURL(ctx, wsURL, header)
	if err != nil {
		return nil, err
	}
	return rod.New().Client(client), nil
}
