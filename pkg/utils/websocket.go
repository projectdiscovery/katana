package utils

import (
	"net/url"
	"regexp"
	"strings"
)

// webSocketURLRegex matches a ws:// or wss:// URL written as a whole string
// literal. A URL built at runtime ("ws://" + location.host, or a template with
// ${...}) has no host in the literal and is left alone.
var webSocketURLRegex = regexp.MustCompile("[\"'`](wss?://[^\"'`\\s<>\\\\$]+)[\"'`]")

// ExtractWebSocketURLs returns the unique WebSocket URLs written as string
// literals in data, in the order they appear.
func ExtractWebSocketURLs(data string) []string {
	if !strings.Contains(data, "ws://") && !strings.Contains(data, "wss://") {
		return nil
	}
	var urls []string
	seen := make(map[string]struct{})
	for _, match := range webSocketURLRegex.FindAllStringSubmatch(data, -1) {
		raw := match[1]
		if _, ok := seen[raw]; ok {
			continue
		}
		if parsed, err := url.Parse(raw); err != nil || parsed.Hostname() == "" {
			continue
		}
		seen[raw] = struct{}{}
		urls = append(urls, raw)
	}
	return urls
}

// IsWebSocketURL reports whether rawURL uses the ws or wss scheme.
func IsWebSocketURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(parsed.Scheme, "ws") || strings.EqualFold(parsed.Scheme, "wss")
}
