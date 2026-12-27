package common

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/types"
	"github.com/stretchr/testify/require"
)

func TestDetectBlock(t *testing.T) {
	tests := []struct {
		name   string
		status int
		header http.Header
		want   string
	}{
		{"cloudflare challenge", http.StatusForbidden, http.Header{"Cf-Mitigated": {"challenge"}, "Server": {"cloudflare"}}, cloudflareChallenge},
		{"datadome", http.StatusForbidden, http.Header{"X-Datadome": {"protected"}, "Server": {"cloudflare"}}, "DataDome"},
		{"perimeterx", http.StatusForbidden, http.Header{"X-Px-Blocked": {"1"}, "Server": {"CloudFront"}}, "PerimeterX"},
		{"akamai", http.StatusForbidden, http.Header{"Server": {"AkamaiGHost"}}, "Akamai"},
		{"lower case names from a browser over http/2", http.StatusForbidden, http.Header{"x-datadome": {"protected"}}, "DataDome"},
		{"plain 403 behind cloudflare", http.StatusForbidden, http.Header{"Server": {"cloudflare"}}, ""},
		{"datadome header on a served page", http.StatusOK, http.Header{"X-Datadome": {"protected"}}, ""},
		{"akamai served page", http.StatusOK, http.Header{"Server": {"AkamaiGHost"}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, DetectBlock(&http.Response{StatusCode: tt.status, Header: tt.header}))
		})
	}
	require.Empty(t, DetectBlock(nil))
}

func TestRespondingHost(t *testing.T) {
	resp := &http.Response{Request: &http.Request{URL: mustURL(t, "https://a.example.com/challenge")}}
	require.Equal(t, "a.example.com", RespondingHost(resp, "https://example.com/"))
	require.Equal(t, "example.com", RespondingHost(&http.Response{}, "https://example.com/path"))
	require.Equal(t, "raw", RespondingHost(nil, "raw"))
}

func TestResponseHostPrefersFinalHost(t *testing.T) {
	resp := &navigation.Response{FinalHost: "B.Example"}
	require.Equal(t, "b.example", ResponseHost(resp, "a.example"))
	resp = &navigation.Response{Resp: &http.Response{Request: &http.Request{URL: mustURL(t, "https://c.example/")}}}
	require.Equal(t, "c.example", ResponseHost(resp, "a.example"))
	require.Equal(t, "a.example", ResponseHost(&navigation.Response{}, "A.Example"))
}

func TestBlockHint(t *testing.T) {
	require.Equal(t, ", try -headless", blockHint(cloudflareChallenge, false))
	require.Empty(t, blockHint(cloudflareChallenge, true))
	require.Empty(t, blockHint("DataDome", false))
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	require.NoError(t, err)
	return parsed
}

func TestWarnBlockedOncePerHost(t *testing.T) {
	shared := &Shared{}
	shared.warnBlocked("a.com", "Akamai", "https://a.com/")
	shared.warnBlocked("a.com", "Akamai", "https://a.com/")
	shared.warnBlocked("b.com", "Akamai", "https://b.com/")

	hosts := 0
	shared.blockWarned.Range(func(_, _ any) bool { hosts++; return true })
	require.Equal(t, 2, hosts)
}

func TestStopForBlockCallsOnBlockedOncePerHost(t *testing.T) {
	var got []types.BlockedHost
	shared := &Shared{Options: &types.CrawlerOptions{Options: &types.Options{
		OnBlocked: func(b types.BlockedHost) { got = append(got, b) },
	}}}
	blocked := func(rawURL string) *http.Response {
		return &http.Response{
			StatusCode: http.StatusForbidden,
			Header:     http.Header{"X-Datadome": {"protected"}},
			Request:    &http.Request{URL: mustURL(t, rawURL)},
		}
	}

	require.True(t, shared.StopForBlock(blocked("https://a.example.com/login"), "https://a.example.com/"))
	require.True(t, shared.StopForBlock(blocked("https://a.example.com/other"), "https://a.example.com/other"))
	require.True(t, shared.StopForBlock(blocked("https://b.example.com/"), "https://b.example.com/"))
	require.False(t, shared.StopForBlock(&http.Response{StatusCode: http.StatusForbidden}, "https://c.example.com/"))

	require.Equal(t, []types.BlockedHost{
		{Host: "a.example.com", Protection: "DataDome", URL: "https://a.example.com/login"},
		{Host: "b.example.com", Protection: "DataDome", URL: "https://b.example.com/"},
	}, got)
}

func TestStopForBlockWithoutOnBlocked(t *testing.T) {
	resp := &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{"X-Px-Blocked": {"1"}}}
	require.True(t, (&Shared{}).StopForBlock(resp, "https://a.example.com/"))
	shared := &Shared{Options: &types.CrawlerOptions{Options: &types.Options{}}}
	require.True(t, shared.StopForBlock(resp, "https://a.example.com/"))
}

func TestBlockedURL(t *testing.T) {
	resp := &http.Response{Request: &http.Request{URL: mustURL(t, "https://a.example.com/landed")}}
	require.Equal(t, "https://a.example.com/landed", BlockedURL(resp, "https://a.example.com/"))
	require.Equal(t, "https://a.example.com/", BlockedURL(&http.Response{}, "https://a.example.com/"))
	require.Equal(t, "https://a.example.com/", BlockedURL(nil, "https://a.example.com/"))
}
