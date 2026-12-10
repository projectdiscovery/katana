package runner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAddSchemeIfNotExists(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"https://example.com", "https://example.com"},
		{"http://example.com", "http://example.com"},
		{"example.com", "https://example.com"},
		{"example.com:8080", "http://example.com:8080"},
		{"httpbin.org", "https://httpbin.org"},
		{"httpbin.org:80", "http://httpbin.org:80"},
		{"https-proxy.example.com/login", "https://https-proxy.example.com/login"},
		{"httpbin.org/proxy/https://example.com", "https://httpbin.org/proxy/https://example.com"},
		{"example.com:8080/redirect/http://example.org", "http://example.com:8080/redirect/http://example.org"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			require.Equal(t, tt.want, addSchemeIfNotExists(tt.input))
		})
	}
}
