package scope

import (
	"net/url"
	"testing"

	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

// TestManagerValidate verifies the Manager's Validate method with various scope configurations,
// including URL pattern matching and host-based DNS validation for different scope types (dn, rdn, fqdn).
func TestManagerValidate(t *testing.T) {
	t.Run("url", func(t *testing.T) {
		manager, err := NewManager([]string{`example`}, []string{`logout\.php`}, "dn", false)
		require.NoError(t, err, "could not create scope manager")

		parsed, _ := urlutil.Parse("https://test.com/index.php/example")
		validated, err := manager.Validate(parsed.URL, "test.com")
		require.NoError(t, err, "could not validate url")
		require.True(t, validated, "could not get correct in-scope validation")

		parsed, _ = urlutil.Parse("https://test.com/logout.php")
		validated, err = manager.Validate(parsed.URL, "another.com")
		require.NoError(t, err, "could not validate url")
		require.False(t, validated, "could not get correct out-scope validation")
	})
	t.Run("host", func(t *testing.T) {
		t.Run("dn", func(t *testing.T) {
			manager, err := NewManager(nil, nil, "dn", false)
			require.NoError(t, err, "could not create scope manager")

			parsed, _ := urlutil.Parse("https://testanother.com/index.php")
			validated, err := manager.Validate(parsed.URL, "test.com")
			require.NoError(t, err, "could not validate host")
			require.True(t, validated, "could not get correct in-scope validation")

			// dn is a keyword scope, so matching must be case-insensitive.
			parsed, _ = urlutil.Parse("https://TESTANOTHER.com/index.php")
			validated, err = manager.Validate(parsed.URL, "test.com")
			require.NoError(t, err, "could not validate host")
			require.True(t, validated, "dn keyword match should be case-insensitive")
		})
		t.Run("rdn", func(t *testing.T) {
			manager, err := NewManager(nil, nil, "rdn", false)
			require.NoError(t, err, "could not create scope manager")

			parsed, _ := urlutil.Parse("https://subdomain.example.com/logout.php")
			validated, err := manager.Validate(parsed.URL, "example.com")
			require.NoError(t, err, "could not validate host")
			require.True(t, validated, "could not get correct in-scope validation")
		})
		t.Run("rdn-boundary", func(t *testing.T) {
			manager, err := NewManager(nil, nil, "rdn", false)
			require.NoError(t, err, "could not create scope manager")

			// The root domain itself must be in scope.
			parsed, _ := urlutil.Parse("https://example.com/index.php")
			validated, err := manager.Validate(parsed.URL, "example.com")
			require.NoError(t, err, "could not validate host")
			require.True(t, validated, "root domain should be in scope")

			// Look-alike domains that merely share the root as a string suffix
			// (without a label boundary) must NOT be treated as in scope, otherwise
			// an attacker-registered domain like evilexample.com would match example.com.
			for _, lookalike := range []string{"https://evilexample.com/index.php", "https://notexample.com/index.php"} {
				parsed, _ = urlutil.Parse(lookalike)
				validated, err = manager.Validate(parsed.URL, "example.com")
				require.NoError(t, err, "could not validate host")
				require.False(t, validated, "look-alike domain must be out of scope for example.com: %s", lookalike)
			}

			// DNS is case-insensitive, so hosts differing from the root only by case
			// must still be in scope (the fqdn path already uses EqualFold).
			for _, inScope := range []string{"https://EXAMPLE.com/index.php", "https://Sub.Example.COM/index.php"} {
				parsed, _ = urlutil.Parse(inScope)
				validated, err = manager.Validate(parsed.URL, "example.com")
				require.NoError(t, err, "could not validate host")
				require.True(t, validated, "mixed-case host must be in scope for example.com: %s", inScope)
			}
		})
		t.Run("localhost", func(t *testing.T) {
			manager, err := NewManager(nil, nil, "rdn", false)
			require.NoError(t, err, "could not create scope manager")

			parsed, _ := urlutil.Parse("http://localhost:8082/logout.php")
			validated, err := manager.Validate(parsed.URL, "localhost")
			require.NoError(t, err, "could not validate host")
			require.True(t, validated, "could not get correct in-scope validation")
		})
		t.Run("fqdn", func(t *testing.T) {
			manager, err := NewManager(nil, nil, "fqdn", false)
			require.NoError(t, err, "could not create scope manager")

			parsed, _ := urlutil.Parse("https://test.com/index.php")
			validated, err := manager.Validate(parsed.URL, "test.com")
			require.NoError(t, err, "could not validate host")
			require.True(t, validated, "could not get correct in-scope validation")

			parsed, _ = urlutil.Parse("https://subdomain.example.com/logout.php")
			validated, err = manager.Validate(parsed.URL, "example.com")
			require.NoError(t, err, "could not validate host")
			require.False(t, validated, "could not get correct out-scope validation")

			parsed, _ = urlutil.Parse("https://example.com/logout.php")
			validated, err = manager.Validate(parsed.URL, "another.com")
			require.NoError(t, err, "could not validate host")
			require.False(t, validated, "could not get correct out-scope validation")
		})
	})
}

// TestGetDomainRDNandDN verifies the extraction of root domain name (RDN) and
// effective top-level domain plus one label (eTLD+1) from a hostname.
func TestGetDomainRDNandDN(t *testing.T) {
	rdn, dn, err := getDomainRDNandRDN("test.projectdiscovery.io")
	require.Nil(t, err, "could not get domain rdn and dn")
	require.Equal(t, "projectdiscovery.io", rdn, "could not get correct rdn")
	require.Equal(t, "projectdiscovery", dn, "could not get correct dn")
}

// TestNoScopeWithOutOfScope verifies that when noScope is enabled, host-based
// DNS validation is bypassed while URL pattern matching (inScope/outOfScope rules)
// continues to function correctly. It tests scenarios with only outOfScope patterns
// and with both inScope and outOfScope patterns to ensure proper filtering behavior.
func TestNoScopeWithOutOfScope(t *testing.T) {
	t.Run("noScope with outOfScope rules", func(t *testing.T) {
		// Create manager with noScope=true and outOfScope patterns
		outOfScopePatterns := []string{
			`logout\.php`,
			`/admin/`,
			`\.js$`,
			`^https?://[^/]+/\?lang=[a-z]{2}`,
		}
		manager, err := NewManager(nil, outOfScopePatterns, "rdn", true)
		require.NoError(t, err, "could not create scope manager with noScope and outOfScope")

		// Test 1: URL from different domain should be allowed (noScope ignores DNS)
		parsed, _ := urlutil.Parse("https://completely-different.com/index.php")
		validated, err := manager.Validate(parsed.URL, "original.com")
		require.NoError(t, err, "could not validate cross-domain URL with noScope")
		require.True(t, validated, "cross-domain URL should be allowed with noScope")

		// Test 2: URL matching outOfScope pattern should be rejected
		parsed, _ = urlutil.Parse("https://completely-different.com/logout.php")
		validated, err = manager.Validate(parsed.URL, "original.com")
		require.NoError(t, err, "could not validate outOfScope URL")
		require.False(t, validated, "outOfScope pattern should still be applied with noScope")

		// Test 3: Normal URLs should be allowed
		parsed, _ = urlutil.Parse("https://any-site.com/products/item123")
		validated, err = manager.Validate(parsed.URL, "original.com")
		require.NoError(t, err, "could not validate normal URL")
		require.True(t, validated, "normal URLs should be allowed")
	})

	t.Run("noScope with both inScope and outOfScope", func(t *testing.T) {
		// Test combining noScope with both inScope and outOfScope
		inScopePatterns := []string{`/api/`, `/products/`}
		outOfScopePatterns := []string{`/api/internal/`, `\.css$`}

		manager, err := NewManager(inScopePatterns, outOfScopePatterns, "fqdn", true)
		require.NoError(t, err, "could not create manager with both scope types")

		// Should be allowed: matches inScope, doesn't match outOfScope
		parsed, _ := urlutil.Parse("https://external.com/api/users")
		validated, err := manager.Validate(parsed.URL, "original.com")
		require.NoError(t, err, "could not validate API endpoint")
		require.True(t, validated, "API endpoint should be allowed")

		// Should be rejected: matches both inScope and outOfScope (outOfScope wins)
		parsed, _ = urlutil.Parse("https://external.com/api/internal/secrets")
		validated, err = manager.Validate(parsed.URL, "original.com")
		require.NoError(t, err, "could not validate internal API")
		require.False(t, validated, "internal API should be excluded by outOfScope")

		// Should be rejected: doesn't match inScope
		parsed, _ = urlutil.Parse("https://external.com/about/company")
		validated, err = manager.Validate(parsed.URL, "original.com")
		require.NoError(t, err, "could not validate about page")
		require.False(t, validated, "about page should be rejected (not in inScope)")

		// Should be rejected: matches outOfScope
		parsed, _ = urlutil.Parse("https://external.com/styles/main.css")
		validated, err = manager.Validate(parsed.URL, "original.com")
		require.NoError(t, err, "could not validate CSS file")
		require.False(t, validated, "CSS files should be excluded")
	})
}

func TestValidateIgnoresTrailingDot(t *testing.T) {
	tests := []struct {
		fieldScope string
		target     string
		root       string
		want       bool
	}{
		{"rdn", "https://www.example.com./", "example.com", true},
		{"rdn", "https://www.example.com/", "example.com.", true},
		{"rdn", "https://other.com./", "example.com.", false},
		{"dn", "https://www.example.com/", "example.com.", true},
		{"fqdn", "https://example.com./", "example.com", true},
		{"fqdn", "https://example.com/", "example.com.", true},
		{"fqdn", "https://www.example.com./", "example.com", false},
		{`^example\.com\.$`, "https://example.com./", "example.com", true},
	}
	for _, tt := range tests {
		t.Run(tt.fieldScope+" "+tt.target+" root "+tt.root, func(t *testing.T) {
			manager, err := NewManager(nil, nil, tt.fieldScope, false)
			require.NoError(t, err)
			target, _ := url.Parse(tt.target)
			inScope, err := manager.Validate(target, tt.root)
			require.NoError(t, err)
			require.Equal(t, tt.want, inScope)
		})
	}
}

func TestValidateRootHostnameCaseInsensitive(t *testing.T) {
	for _, fieldScope := range []string{"rdn", "dn"} {
		t.Run(fieldScope, func(t *testing.T) {
			manager, err := NewManager(nil, nil, fieldScope, false)
			require.NoError(t, err)

			other, _ := url.Parse("https://other.co.uk/")
			own, _ := url.Parse("https://sub.example.co.uk/")

			// a root host typed in upper case must scope like the lowercase one
			inScope, err := manager.Validate(other, "Example.Co.UK")
			require.NoError(t, err)
			require.False(t, inScope, "an unrelated .co.uk host must stay out of scope")

			inScope, err = manager.Validate(own, "Example.Co.UK")
			require.NoError(t, err)
			require.True(t, inScope)
		})
	}
}

func TestValidateRootWithoutDomainName(t *testing.T) {
	tests := []struct {
		fieldScope string
		target     string
		root       string
		want       bool
	}{
		{"dn", "http://localhost:8080/", "localhost", true},
		{"dn", "http://api.localhost/", "localhost", true},
		{"dn", "https://example.com/", "localhost", false},
		{"dn", "https://example.com/", "intranet", false},
		{"dn", "http://10.0.0.1/", "10.0.0.1", true},
		{"dn", "https://cdn0.example.com/", "10.0.0.1", false},
		{"dn", "https://example.com/", "::1", false},
		{"rdn", "https://cdn0.example.com/", "10.0.0.1", false},
		{"rdn", "http://10.0.0.1/", "10.0.0.1", true},
	}
	for _, tt := range tests {
		t.Run(tt.fieldScope+" "+tt.target+" root "+tt.root, func(t *testing.T) {
			manager, err := NewManager(nil, nil, tt.fieldScope, false)
			require.NoError(t, err)
			target, _ := url.Parse(tt.target)
			inScope, err := manager.Validate(target, tt.root)
			require.NoError(t, err)
			require.Equal(t, tt.want, inScope)
		})
	}
}

func TestValidateCustomFieldScopeNoFallthrough(t *testing.T) {
	tests := []struct {
		name       string
		fieldScope string
		target     string
		root       string
		want       bool
	}{
		{"ip seed non-matching regex", `^example\.com$`, "http://127.0.0.1/", "127.0.0.1", false},
		{"ip seed matching regex", `^127\.0\.0\.1$`, "http://127.0.0.1/", "127.0.0.1", true},
		{"malformed root non-matching regex", `^example\.com$`, "https://other.com/", "", false},
		{"domain non-matching regex", `^api\.example\.com$`, "https://example.com/", "example.com", false},
		{"domain matching regex", `^api\.example\.com$`, "https://api.example.com/", "example.com", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager, err := NewManager(nil, nil, tt.fieldScope, false)
			require.NoError(t, err)
			target, err := url.Parse(tt.target)
			require.NoError(t, err)
			inScope, err := manager.Validate(target, tt.root)
			require.NoError(t, err)
			require.Equal(t, tt.want, inScope)
		})
	}
}

func TestValidateScopedIPv6AndCanonicalIPv6(t *testing.T) {
	tests := []struct {
		name       string
		fieldScope string
		target     string
		root       string
		want       bool
	}{
		{"rdn blocks loopback ipv6 with root domain zone", "rdn", "http://[::1%25.example.com]/admin", "example.com", false},
		{"rdn blocks link-local ipv6 with root domain zone", "rdn", "http://[fe80::1%25.example.com]/admin", "example.com", false},
		{"dn blocks loopback ipv6 with root keyword zone", "dn", "http://[::1%25example]/admin", "example.com", false},
		{"dn blocks link-local ipv6 with root keyword zone", "dn", "http://[fe80::1%25example]/admin", "example.com", false},
		{"fqdn blocks scoped ipv6 against domain root", "fqdn", "http://[::1%25example.com]/admin", "example.com", false},
		{"scoped ipv6 root blocks domain target", "rdn", "https://example.com/", "fe80::1%eth0", false},
		{"scoped ipv6 different zones rejected", "rdn", "http://[fe80::1%25eth0]/", "fe80::1%eth1", false},
		{"scoped ipv6 same zone accepted", "rdn", "http://[fe80::1%25eth0]/", "fe80::1%eth0", true},
		{"canonical ipv6 matches expanded form in rdn", "rdn", "http://[2001:0db8:0000:0000:0000:0000:0000:0001]/api", "2001:db8::1", true},
		{"canonical ipv6 matches expanded form in fqdn", "fqdn", "http://[0:0:0:0:0:0:0:1]/api", "::1", true},
		{"different ipv6 rejected", "rdn", "http://[2001:db8::2]/api", "2001:db8::1", false},
		{"ipv4-mapped ipv6 matches ipv4 root", "rdn", "http://[::ffff:127.0.0.1]/", "127.0.0.1", true},
		{"ipv4-mapped ipv6 matches ipv4 root in fqdn", "fqdn", "http://[::ffff:127.0.0.1]/", "127.0.0.1", true},
		{"custom regex blocks zoned ipv6 spoofing domain", `^(.+\.)?example\.com$`, "http://[::1%25.example.com]/admin", "example.com", false},
		{"custom regex matches uppercase zoned ipv6 as written", "^FE80:", "http://[FE80::1%25eth0]/", "example.com", true},
		{"custom regex matches zoned ipv6 without zone", "^::1$", "http://[::1%25eth0]/", "example.com", true},
		{"custom regex matches expanded zoned ipv6 as written", "^0:0:0:0:0:0:0:1$", "http://[0:0:0:0:0:0:0:1%25eth0]/", "example.com", true},
		{"custom regex preserves trailing dot when stripping zone", `^FE80::1\.$`, "http://[FE80::1%25eth0.]/", "example.com", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager, err := NewManager(nil, nil, tt.fieldScope, false)
			require.NoError(t, err)
			target, err := url.Parse(tt.target)
			require.NoError(t, err)
			inScope, err := manager.Validate(target, tt.root)
			require.NoError(t, err)
			require.Equal(t, tt.want, inScope)
		})
	}
}

// an internationalized name and its ASCII form are one host, so a seed and a
// link written in either form are in scope for each other
func TestManagerValidateInternationalizedHost(t *testing.T) {
	for _, fieldScope := range []string{"rdn", "fqdn"} {
		t.Run(fieldScope, func(t *testing.T) {
			manager, err := NewManager(nil, nil, fieldScope, false)
			require.NoError(t, err, "could not create scope manager")

			// seed written in its own script, link written in ASCII
			parsed, _ := urlutil.Parse("https://xn--fsqu00a.xn--fiqs8s/x")
			validated, err := manager.Validate(parsed.URL, "例子.中国")
			require.NoError(t, err, "could not validate url")
			require.True(t, validated, "ascii form of the seed host should be in scope")

			// seed written in ASCII, link written in its own script
			parsed, _ = urlutil.Parse("https://例子.中国/x")
			validated, err = manager.Validate(parsed.URL, "xn--fsqu00a.xn--fiqs8s")
			require.NoError(t, err, "could not validate url")
			require.True(t, validated, "internationalized form of the seed host should be in scope")

			// another host stays out of scope
			parsed, _ = urlutil.Parse("https://xn--80ak6aa92e.com/x")
			validated, err = manager.Validate(parsed.URL, "例子.中国")
			require.NoError(t, err, "could not validate url")
			require.False(t, validated, "another host should stay out of scope")
		})
	}
}

// a custom regex written in the host's own script matches the host the crawl
// requests, which is the ASCII form
func TestManagerValidateCustomScopeUnicodeHost(t *testing.T) {
	manager, err := NewManager(nil, nil, `^例子\.中国$`, false)
	require.NoError(t, err, "could not create scope manager")

	parsed, _ := urlutil.Parse("https://xn--fsqu00a.xn--fiqs8s/x")
	validated, err := manager.Validate(parsed.URL, "xn--fsqu00a.xn--fiqs8s")
	require.NoError(t, err, "could not validate url")
	require.True(t, validated, "unicode regex should match the ascii form of the host")

	parsed, _ = urlutil.Parse("https://example.com/x")
	validated, err = manager.Validate(parsed.URL, "example.com")
	require.NoError(t, err, "could not validate url")
	require.False(t, validated, "unicode regex should not match another host")
}

// the dn keyword is read in the name's own script: bücher.de contains bücher,
// its ASCII form does not
func TestManagerValidateDNKeywordWithUnicodeHost(t *testing.T) {
	manager, err := NewManager(nil, nil, "dn", false)
	require.NoError(t, err, "could not create scope manager")

	parsed, _ := urlutil.Parse("https://xn--bcher-kva.de/x")
	validated, err := manager.Validate(parsed.URL, "xn--bcher-kva.de")
	require.NoError(t, err, "could not validate url")
	require.True(t, validated, "keyword should match the name in its own script")

	parsed, _ = urlutil.Parse("https://xn--shop-bcher-feb.de/x")
	validated, err = manager.Validate(parsed.URL, "xn--bcher-kva.de")
	require.NoError(t, err, "could not validate url")
	require.True(t, validated, "subdomain keyword should match the name in its own script")

	parsed, _ = urlutil.Parse("https://example.com/x")
	validated, err = manager.Validate(parsed.URL, "xn--bcher-kva.de")
	require.NoError(t, err, "could not validate url")
	require.False(t, validated, "another host should stay out of scope")
}

// an ordinary ASCII host keeps the result a case-sensitive custom regex gave it
// before internationalized hosts were read in their own script
func TestManagerValidateCustomScopeKeepsASCIICase(t *testing.T) {
	manager, err := NewManager(nil, nil, `^example\.com$`, false)
	require.NoError(t, err, "could not create scope manager")

	parsed, _ := urlutil.Parse("https://EXAMPLE.com/x")
	validated, err := manager.Validate(parsed.URL, "EXAMPLE.com")
	require.NoError(t, err, "could not validate url")
	require.False(t, validated, "a case sensitive regex should not match another case")

	parsed, _ = urlutil.Parse("https://example.com/x")
	validated, err = manager.Validate(parsed.URL, "example.com")
	require.NoError(t, err, "could not validate url")
	require.True(t, validated, "the same case should still match")
}

// an internationalized host is one host with its ASCII form, label by label: a
// label a strict lookup refuses, such as an underscore, does not take the rest
// of the name out of scope
func TestValidateReadsAnInternationalizedHostLabelByLabel(t *testing.T) {
	tests := []struct {
		fieldScope string
		target     string
		root       string
		want       bool
	}{
		{"rdn", "https://my_shop.例子.中国/x", "例子.中国", true},
		{"rdn", "https://my_shop.xn--fsqu00a.xn--fiqs8s/x", "例子.中国", true},
		{"rdn", "https://my_shop.例子.中国/x", "xn--fsqu00a.xn--fiqs8s", true},
		{"rdn", "https://例子.中国/x", "xn--fsqu00a.xn--fiqs8s", true},
		{"rdn", "https://my_shop.例子.中国/x", "other.中国", false},
		{"dn", "https://my_shop.例子.中国/x", "xn--fsqu00a.xn--fiqs8s", true},
		{"fqdn", "https://my_shop.例子.中国/x", "xn--fsqu00a.xn--fiqs8s", false},
	}
	for _, tt := range tests {
		t.Run(tt.fieldScope+" "+tt.target+" root "+tt.root, func(t *testing.T) {
			manager, err := NewManager(nil, nil, tt.fieldScope, false)
			require.NoError(t, err)
			target, _ := url.Parse(tt.target)
			inScope, err := manager.Validate(target, tt.root)
			require.NoError(t, err)
			require.Equal(t, tt.want, inScope)
		})
	}
}
