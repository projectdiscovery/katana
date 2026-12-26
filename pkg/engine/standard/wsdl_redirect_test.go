package standard

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// A service that upgrades http to https in a redirect answers from the URL
// after the hop, and soapServiceParser builds the probe from that URL. The
// WSDL-only plan keeps the probe for the URL it was built from, so a scheme
// redirect must not drop the only request an error document leaves behind.
func TestCrawlKeepsTheProbeOfAServiceBehindASchemeRedirect(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	service := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.RequestURI())
		mu.Unlock()
		if r.URL.Query().Has("wsdl") {
			w.Header().Set("Content-Type", "text/xml")
			_, _ = w.Write([]byte(`<?xml version="1.0"?><definitions/>`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`<html><body><h1>Service error</h1></body></html>`))
	}))
	t.Cleanup(service.Close)

	upgrade := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="/svc/Orders.asmx">orders</a></body></html>`))
			return
		}
		w.Header().Set("Location", service.URL+r.URL.RequestURI())
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	t.Cleanup(upgrade.Close)

	crawlFetched(t, upgrade, 2)

	mu.Lock()
	defer mu.Unlock()
	require.Contains(t, asked, "/svc/Orders.asmx?wsdl", "the probe survives the scheme redirect")
}
