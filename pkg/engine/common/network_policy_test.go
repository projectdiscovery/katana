package common

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/queue"
	"github.com/projectdiscovery/networkpolicy"
	"github.com/stretchr/testify/require"
)

func newExcludePolicy(t *testing.T, excludes ...string) *networkpolicy.NetworkPolicy {
	t.Helper()

	np, err := networkpolicy.New(networkpolicy.Options{DenyList: excludes})
	require.NoError(t, err)
	return np
}

// A host the -exclude policy denies is not requested when a crawled page links
// to it. The runner checks the policy on the seed targets only, so without the
// check in Enqueue every discovered link to an excluded host is fetched.
func TestEnqueueSkipsExcludedHost(t *testing.T) {
	shared, writer := newTestShared(3)
	shared.Options.NetworkPolicy = newExcludePolicy(t, "10.0.0.1")
	q, _ := queue.New("depth-first")

	shared.Enqueue(q,
		&navigation.Request{Method: http.MethodGet, URL: "http://10.0.0.1/admin", Depth: 1},
		&navigation.Request{Method: http.MethodGet, URL: "https://example.com/page", Depth: 1},
	)

	require.Equal(t, 1, q.Len(), "only the host the policy allows is queued")
	item := <-q.Pop()
	require.NotNil(t, item)
	require.Equal(t, "https://example.com/page", item.(*navigation.Request).URL)
	require.Empty(t, writer.results, "an excluded URL is not reported as a crawl result")
}

// The policy covers a regex exclusion as well as an address, and it keeps
// applying at every depth.
func TestEnqueueSkipsExcludedRegexAtAnyDepth(t *testing.T) {
	shared, _ := newTestShared(5)
	shared.Options.NetworkPolicy = newExcludePolicy(t, `excluded\.test`)
	q, _ := queue.New("depth-first")

	shared.Enqueue(q,
		&navigation.Request{Method: http.MethodGet, URL: "https://excluded.test/page", Depth: 1},
		&navigation.Request{Method: http.MethodGet, URL: "https://excluded.test/deep/page", Depth: 4},
		&navigation.Request{Method: http.MethodGet, URL: "https://example.com/page", Depth: 1},
	)

	require.Equal(t, 1, q.Len(), "no URL on the excluded host is queued at any depth")
	item := <-q.Pop()
	require.NotNil(t, item)
	require.Equal(t, "https://example.com/page", item.(*navigation.Request).URL)
}

// Without -exclude nothing is filtered.
func TestEnqueueKeepsURLsWithoutExcludePolicy(t *testing.T) {
	shared, _ := newTestShared(3)
	q, _ := queue.New("depth-first")

	shared.Enqueue(q, &navigation.Request{Method: http.MethodGet, URL: "http://10.0.0.1/admin", Depth: 1})

	require.Equal(t, 1, q.Len())
}

// -exclude is a host filter: a deny regex must match the host (with port), not
// the URL path.
func TestEnqueueExcludeMatchesHostNotPath(t *testing.T) {
	shared, _ := newTestShared(3)
	shared.Options.NetworkPolicy = newExcludePolicy(t, "admin")
	q, _ := queue.New("depth-first")

	shared.Enqueue(q,
		&navigation.Request{Method: http.MethodGet, URL: "http://127.0.0.1:8000/admin/panel", Depth: 1},
		&navigation.Request{Method: http.MethodGet, URL: "http://admin.example.com/page", Depth: 1},
	)

	require.Equal(t, 1, q.Len())
	item := <-q.Pop()
	require.NotNil(t, item)
	require.Equal(t, "http://127.0.0.1:8000/admin/panel", item.(*navigation.Request).URL)
}

// Transport defaults and IP-literal addresses are checked without blocking on
// system DNS, so a policy that denies port 80 or loopback ranges covers URLs
// without an explicit port and IP literals while still allowing hostnames
// offline or behind a proxy.
func TestValidateNetworkPolicyEffectivePortAndAddress(t *testing.T) {
	portPolicy, err := networkpolicy.New(networkpolicy.Options{DenyPortList: []int{80}})
	require.NoError(t, err)
	require.False(t, ValidateNetworkPolicy(portPolicy, "http://app.example.com/graphql"), "the default http port is 80")
	require.True(t, ValidateNetworkPolicy(portPolicy, "https://app.example.com/graphql"))
	require.True(t, ValidateNetworkPolicy(portPolicy, "http://app.example.com:8080/graphql"))

	addressPolicy, err := networkpolicy.New(networkpolicy.Options{DenyList: []string{"127.0.0.0/8"}})
	require.NoError(t, err)
	require.False(t, ValidateNetworkPolicy(addressPolicy, "http://127.0.0.1:8080/graphql"))
	require.True(t, ValidateNetworkPolicy(addressPolicy, "http://does-not-resolve.invalid/graphql"), "hostnames are not blocked on OS DNS")
}

// HTTP redirects to an excluded host must not be followed by the session client
// even when no scope manager is configured (-ns).
func TestCrawlSessionDoesNotFollowRedirectToExcludedHost(t *testing.T) {
	var excludedHits int32
	excluded := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&excludedHits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer excluded.Close()

	seed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, excluded.URL+"/redirected", http.StatusFound)
	}))
	defer seed.Close()

	excludedURL, err := url.Parse(excluded.URL)
	require.NoError(t, err)

	dialer, err := fastdialer.NewDialer(fastdialer.DefaultOptions)
	require.NoError(t, err)
	defer dialer.Close()

	shared, _ := newTestShared(3)
	shared.Options.Dialer = dialer
	shared.Options.Options.Strategy = "depth-first"
	shared.Options.Options.Timeout = 5
	shared.Options.NetworkPolicy = newExcludePolicy(t, excludedURL.Host)

	session, err := shared.NewCrawlSessionWithURL(seed.URL)
	require.NoError(t, err)
	defer session.Close()

	resp, err := session.HttpClient.Get(seed.URL + "/r")
	require.NoError(t, err)
	_ = resp.Body.Close()

	require.Equal(t, http.StatusFound, resp.StatusCode, "redirect to excluded host must not be followed")
	require.Equal(t, int32(0), atomic.LoadInt32(&excludedHits), "excluded host must not receive any request")
}
