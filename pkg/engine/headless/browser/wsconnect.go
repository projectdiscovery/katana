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
		header.Add(name, strings.TrimSpace(value))
	}
	return header, nil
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
	for name, values := range header {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	res, err := http.DefaultClient.Do(req)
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

// connectWithHeaders attaches rod to an existing browser, sending header on
// both the discovery request and the websocket handshake.
func connectWithHeaders(ctx context.Context, raw string, header http.Header) (*rod.Browser, error) {
	wsURL, err := resolveWSURL(ctx, raw, header)
	if err != nil {
		return nil, err
	}
	client, err := cdp.StartWithURL(ctx, wsURL, header)
	if err != nil {
		return nil, err
	}
	return rod.New().Client(client), nil
}
