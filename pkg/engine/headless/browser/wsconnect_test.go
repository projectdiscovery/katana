package browser

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // required by the websocket handshake
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

const wsToken = "Bearer secret-token"

// newCDPServer serves /json/version and a websocket upgrade endpoint, and
// refuses both unless the Authorization header is present, like hosted CDP
// providers do.
func newCDPServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	var mu sync.Mutex
	var conns []net.Conn
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != wsToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// report an internal host on purpose: the host the user gave must win
		_, _ = io.WriteString(w, `{"webSocketDebuggerUrl":"ws://internal.invalid:1/devtools/browser/abc"}`)
	})
	upgrade := func(w http.ResponseWriter, r *http.Request) {
		// the websocket endpoint also takes a token in the query, as some
		// gateways do; /json/version does not
		if r.Header.Get("Authorization") != wsToken && r.URL.Query().Get("token") != "t0k" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		mu.Lock()
		conns = append(conns, conn)
		mu.Unlock()
		sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")) //nolint:gosec
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
			base64.StdEncoding.EncodeToString(sum[:]) + "\r\n\r\n")
		_ = rw.Flush()
		_, _ = bufio.NewReader(conn).ReadByte() // hold until the client goes away
	}
	mux.HandleFunc("/devtools/browser/abc", upgrade)
	// a gateway that upgrades at the root
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		upgrade(w, r)
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	// srv.Close does not close hijacked connections
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	return srv
}

func TestParseChromeWSHeaders(t *testing.T) {
	h, err := ParseChromeWSHeaders([]string{"Authorization: Bearer a:b", "  X-Test:1  ", ""})
	require.NoError(t, err)
	require.Equal(t, "Bearer a:b", h.Get("Authorization"))
	require.Equal(t, "1", h.Get("X-Test"))

	h, err = ParseChromeWSHeaders(nil)
	require.NoError(t, err)
	require.Empty(t, h)

	for _, bad := range []string{"no-colon-secret-value", ": value", "Bad Name: secret-value", "X-Test: secret\r\nInjected: 1", "X-Test: secret\x00value"} {
		_, err = ParseChromeWSHeaders([]string{bad})
		require.Error(t, err)
		require.NotContains(t, err.Error(), "secret-value")
	}
}

func TestRedactHeaderLine(t *testing.T) {
	require.Equal(t, "Authorization: <redacted>", RedactHeaderLine("Authorization: Bearer abc"))
}

func TestResolveWSURLSendsHeadersAndKeepsHost(t *testing.T) {
	srv := newCDPServer(t)
	hostPort := strings.TrimPrefix(srv.URL, "http://")
	header, err := ParseChromeWSHeaders([]string{"Authorization: " + wsToken})
	require.NoError(t, err)

	for _, in := range []string{srv.URL, "ws://" + hostPort, "ws://" + hostPort + "/devtools/browser/abc", hostPort} {
		got, err := resolveWSURL(context.Background(), in, header)
		require.NoError(t, err, in)
		require.Equal(t, "ws://"+hostPort+"/devtools/browser/abc", got, in)
	}

	_, err = resolveWSURL(context.Background(), srv.URL, nil)
	require.ErrorContains(t, err, "401")
}

func TestConnectWithHeaders(t *testing.T) {
	srv := newCDPServer(t)
	header, err := ParseChromeWSHeaders([]string{"Authorization: " + wsToken})
	require.NoError(t, err)

	b, err := connectWithHeaders(context.Background(), srv.URL, header)
	require.NoError(t, err)
	require.NotNil(t, b)

	// without the header the provider rejects the connection
	_, err = connectWithHeaders(context.Background(), srv.URL, nil)
	require.Error(t, err)
}

func TestResolveWSURLRoutesHostHeader(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = io.WriteString(w, `{"webSocketDebuggerUrl":"ws://internal.invalid:1/devtools/browser/abc"}`)
	}))
	t.Cleanup(srv.Close)
	header, err := ParseChromeWSHeaders([]string{"Host: browser.example.test"})
	require.NoError(t, err)

	_, err = resolveWSURL(context.Background(), srv.URL, header)
	require.NoError(t, err)
	require.Equal(t, "browser.example.test", gotHost)
}

func TestDirectWSURLKeepsPathAndQuery(t *testing.T) {
	for _, in := range []string{
		"wss://provider.example/session/abc?token=t0k",
		"wss://provider.example?token=t0k",
		"wss://provider.example/?token=t0k",
		"ws://127.0.0.1:9222",
		"ws://127.0.0.1:9222/",
	} {
		got, err := directWSURL(in)
		require.NoError(t, err, in)
		require.Equal(t, in, got)
	}

	for _, in := range []string{"http://127.0.0.1:9222", "https://provider.example/", "http://127.0.0.1:9222/x", "127.0.0.1:9222", "9222"} {
		got, err := directWSURL(in)
		require.NoError(t, err, in)
		require.Empty(t, got, in)
	}
}

func TestConnectWithHeadersDialsRootWSURLDirectly(t *testing.T) {
	srv := newCDPServer(t)
	hostPort := strings.TrimPrefix(srv.URL, "http://")
	header, err := ParseChromeWSHeaders([]string{"X-Test: 1"})
	require.NoError(t, err)

	// the token only works on the websocket endpoint, so discovery would fail
	for _, in := range []string{"ws://" + hostPort + "?token=t0k", "ws://" + hostPort + "/?token=t0k"} {
		b, err := connectWithHeaders(context.Background(), in, header)
		require.NoError(t, err, in)
		require.NotNil(t, b, in)
	}
}

func TestConnectWithHeadersUsesExplicitWSURLDirectly(t *testing.T) {
	srv := newCDPServer(t)
	hostPort := strings.TrimPrefix(srv.URL, "http://")
	header, err := ParseChromeWSHeaders([]string{"Authorization: " + wsToken})
	require.NoError(t, err)

	b, err := connectWithHeaders(context.Background(), "ws://"+hostPort+"/devtools/browser/abc", header)
	require.NoError(t, err)
	require.NotNil(t, b)
}

func TestResolveWSURLRefusesCrossOriginRedirect(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(r.Header.Get("X-Api-Key") != "")
		_, _ = io.WriteString(w, `{"webSocketDebuggerUrl":"ws://x.invalid/devtools/browser/abc"}`)
	}))
	t.Cleanup(other.Close)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/json/version", http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	header, err := ParseChromeWSHeaders([]string{"X-Api-Key: secret-key"})
	require.NoError(t, err)
	_, err = resolveWSURL(context.Background(), origin.URL, header)
	require.Error(t, err)
	require.False(t, leaked.Load())
}

func TestResolveWSURLKeepsHostOnSameOriginRedirect(t *testing.T) {
	var gotHost atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("hop") != "" {
			// an absolute redirect to the same origin
			local := r.Context().Value(http.LocalAddrContextKey).(net.Addr).String()
			http.Redirect(w, r, "http://"+local+"/json/version", http.StatusFound)
			return
		}
		gotHost.Store(r.Host)
		_, _ = io.WriteString(w, `{"webSocketDebuggerUrl":"ws://x.invalid/devtools/browser/abc"}`)
	}))
	t.Cleanup(srv.Close)

	header, err := ParseChromeWSHeaders([]string{"Host: browser.example.test"})
	require.NoError(t, err)
	_, err = resolveWSURL(context.Background(), srv.URL+"?hop=1", header)
	require.NoError(t, err)
	require.Equal(t, "browser.example.test", gotHost.Load())
}
