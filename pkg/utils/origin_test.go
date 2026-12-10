package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSameOrigin(t *testing.T) {
	require.True(t, SameOrigin("https://a.test/", "https://a.test/path"))
	require.True(t, SameOrigin("https://a.test/", "https://a.test:443/path"))
	require.True(t, SameOrigin("https://a.test/", "https://a.test:0443/path"))
	require.True(t, SameOrigin("http://127.0.0.1:08080/", "http://127.0.0.1:8080/static/app.js"))
	require.False(t, SameOrigin("http://127.0.0.1:08080/", "http://127.0.0.1:8081/static/app.js"))
	require.False(t, SameOrigin("https://a.test/", "https://a.test:8443/path"))
	require.False(t, SameOrigin("https://a.test/", "http://a.test/path"))
	require.False(t, SameOrigin("https://a.test/", "https://b.test/path"))
	require.False(t, SameOrigin("", "https://a.test/"))
}
