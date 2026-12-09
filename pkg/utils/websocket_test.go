package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractWebSocketURLs(t *testing.T) {
	js := `const a = new WebSocket("wss://example.com/live?room=1");
const b = new WebSocket('ws://127.0.0.1:8080/feed');
const c = new WebSocket(` + "`wss://example.com/live?room=1`" + `);
const d = new WebSocket("ws://" + location.host + "/built");
const e = new WebSocket(` + "`wss://${host}/templated`" + `);
const f = "see wss:// docs";`
	require.Equal(t, []string{"wss://example.com/live?room=1", "ws://127.0.0.1:8080/feed"}, ExtractWebSocketURLs(js))
	require.Empty(t, ExtractWebSocketURLs(`<a href="https://example.com/">x</a>`))
}

func TestIsWebSocketURL(t *testing.T) {
	require.True(t, IsWebSocketURL("ws://example.com/a"))
	require.True(t, IsWebSocketURL("WSS://example.com/a"))
	require.False(t, IsWebSocketURL("https://example.com/ws://x"))
	require.False(t, IsWebSocketURL("://bad"))
}
