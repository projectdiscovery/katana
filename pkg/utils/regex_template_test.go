package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestExtractRelativeEndpointsTemplateLiterals(t *testing.T) {
	tests := []struct {
		name string
		data string
		want []string
	}{
		{"backtick path", "fetch(`/api/users/list`)", []string{"/api/users/list"}},
		{"backtick absolute url", "const u = `https://example.com/v1/data`", []string{"https://example.com/v1/data"}},
		{"backtick file", "import(`./chunk-abc.js`)", []string{"./chunk-abc.js"}},
		{"backtick query stops at the closing backtick", "get(`/api/items?id=1&sort=asc`, opts)", []string{"/api/items?id=1&sort=asc"}},
		{"static prefix before an interpolation", "get(`/api/users/${id}/posts`)", []string{"/api/users/"}},
		{"quotes still work", `fetch("/api/users/list")`, []string{"/api/users/list"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, ExtractRelativeEndpoints(tc.data))
		})
	}
}
