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

func TestValidateMatchesTheDefaultPort(t *testing.T) {
	tests := []struct {
		name       string
		inScope    []string
		outOfScope []string
		target     string
		want       bool
	}{
		{"out-of-scope https default port rejects portless url", nil, []string{`example\.com:443`}, "https://example.com/a", false},
		{"out-of-scope http default port rejects portless url", nil, []string{`example\.com:80`}, "http://example.com/a", false},
		{"in-scope https default port accepts portless url", []string{`example\.com:443`}, nil, "https://example.com/a", true},
		{"in-scope http default port accepts portless url", []string{`example\.com:80`}, nil, "http://example.com/a", true},
		{"in-scope https default port does not match http", []string{`example\.com:443`}, nil, "http://example.com/a", false},
		{"out-of-scope https default port does not match http", nil, []string{`example\.com:443`}, "http://example.com/a", true},
		{"in-scope written spelling still rejected by out-of-scope default port", []string{`example\.com`}, []string{`example\.com:443`}, "https://example.com/a", false},
		{"in-scope default port accepts url with other out-of-scope written rule", []string{`example\.com:443`}, []string{`example\.com/login`}, "https://example.com/a", true},
		{"out-of-scope written spelling still wins with in-scope default port", []string{`example\.com:443`}, []string{`example\.com/login`}, "https://example.com/login", false},
		{"ipv6 in-scope https default port", []string{`\[2001:db8::1\]:443`}, nil, "https://[2001:db8::1]/a", true},
		{"ipv6 out-of-scope http default port", nil, []string{`\[2001:db8::1\]:80`}, "http://[2001:db8::1]/a", false},
		{"url with another port does not get default port", []string{`example\.com:443`}, nil, "https://example.com:8443/a", false},
		{"url with another port matches its own port", []string{`example\.com:8443`}, nil, "https://example.com:8443/a", true},
		{"url with another port is not rejected by out-of-scope default port", []string{`example\.com`}, []string{`example\.com:443`}, "https://example.com:8443/a", true},
		{"explicit default port matches rule", []string{`example\.com:443`}, nil, "https://example.com:443/a", true},
		{"ftp default port matches rule", []string{`example\.com:21`}, nil, "ftp://example.com/a", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manager, err := NewManager(tt.inScope, tt.outOfScope, "", true)
			require.NoError(t, err)
			target, err := url.Parse(tt.target)
			require.NoError(t, err)
			got, err := manager.Validate(target, "example.com")
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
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

// a rule can be written in a host's own script while the crawl requests that
// host in ASCII, or the other way round, and an exclusion written either way
// holds
func TestScopeMatchesAHostInItsOwnScript(t *testing.T) {
	asciiURL, err := url.Parse("https://xn--fsqu00a.xn--fiqs8s/x")
	require.NoError(t, err)
	ownScriptURL, err := url.Parse("https://例子.中国/x")
	require.NoError(t, err)

	inScope, err := NewManager([]string{`例子\.中国`}, nil, "", false)
	require.NoError(t, err)
	in, err := inScope.Validate(asciiURL, "xn--fsqu00a.xn--fiqs8s")
	require.NoError(t, err)
	require.True(t, in, "an in-scope rule in the host's own script did not match its ASCII form")

	asciiRule, err := NewManager([]string{`xn--fsqu00a\.xn--fiqs8s`}, nil, "", false)
	require.NoError(t, err)
	in, err = asciiRule.Validate(ownScriptURL, "例子.中国")
	require.NoError(t, err)
	require.True(t, in, "an in-scope rule in ASCII did not match the host in its own script")

	excluded, err := NewManager(nil, []string{`例子\.中国`}, "", false)
	require.NoError(t, err)
	in, err = excluded.Validate(asciiURL, "xn--fsqu00a.xn--fiqs8s")
	require.NoError(t, err)
	require.False(t, in, "an exclusion in the host's own script did not exclude its ASCII form")

	plain, err := NewManager([]string{`example\.com`}, nil, "", false)
	require.NoError(t, err)
	in, err = plain.Validate(asciiURL, "xn--fsqu00a.xn--fiqs8s")
	require.NoError(t, err)
	require.False(t, in, "an unrelated rule matched an internationalized host")
}

// the DNS check reads a seed and a link to it as one host whichever spelling
// each was written in
func TestScopeMatchesTheOtherSpellingInTheDNSFields(t *testing.T) {
	asciiURL, err := url.Parse("https://xn--fsqu00a.xn--fiqs8s/x")
	require.NoError(t, err)
	ownScriptURL, err := url.Parse("https://例子.中国/x")
	require.NoError(t, err)

	for _, field := range []string{"rdn", "fqdn", "dn"} {
		manager, err := NewManager(nil, nil, field, false)
		require.NoError(t, err)
		in, err := manager.Validate(asciiURL, "例子.中国")
		require.NoError(t, err)
		require.True(t, in, "%s: an ASCII link under a seed in its own script was out of scope", field)

		in, err = manager.Validate(ownScriptURL, "xn--fsqu00a.xn--fiqs8s")
		require.NoError(t, err)
		require.True(t, in, "%s: a link in its own script under an ASCII seed was out of scope", field)
	}
}

// the other spellings change the host only: the user, an empty query and the
// escaped fragment are the url's own and a rule that reads them keeps matching
func TestScopeSpellingsKeepTheRestOfTheURL(t *testing.T) {
	excluded, err := NewManager(nil, []string{`例子\.中国`}, "", false)
	require.NoError(t, err)
	ownScriptURL, err := url.Parse("https://例子.中国/x")
	require.NoError(t, err)
	in, err := excluded.Validate(ownScriptURL, "例子.中国")
	require.NoError(t, err)
	require.False(t, in, "an exclusion in the host's own script did not match the url written that way")

	// the url is written in the host's own script, and each rule names the ASCII
	// spelling of the host plus the part of the url it keeps, so only the
	// converted spelling can satisfy it
	cases := map[string]string{
		"https://alice@例子.中国/x":      `^https://[^/@]+@xn--fsqu00a\.xn--fiqs8s/x$`,
		"https://例子.中国/x?":           `^https://xn--fsqu00a\.xn--fiqs8s/x\?$`,
		"https://例子.中国/x#%2Fprivate": `^https://xn--fsqu00a\.xn--fiqs8s/x#%2Fprivate$`,
	}
	for raw, rule := range cases {
		manager, err := NewManager([]string{rule}, nil, "", false)
		require.NoError(t, err)
		parsed, err := url.Parse(raw)
		require.NoError(t, err)
		in, err := manager.Validate(parsed, "xn--fsqu00a.xn--fiqs8s")
		require.NoError(t, err)
		require.True(t, in, "%s: the other spelling lost part of the url the rule reads", raw)
	}
}

// an ASCII rule still matches a host that mixes an underscore label with an
// internationalized one
func TestScopeMatchesAMixedHostInASCII(t *testing.T) {
	manager, err := NewManager([]string{`a_b\.xn--fsqu00a\.xn--fiqs8s`}, nil, "", false)
	require.NoError(t, err)
	parsed, err := url.Parse("https://a_b.例子.中国/x")
	require.NoError(t, err)
	in, err := manager.Validate(parsed, "a_b.例子.中国")
	require.NoError(t, err)
	require.True(t, in, "an ASCII rule did not match a mixed underscore and internationalized host")
}

// the dn keyword is read in the name's own script, and a seed with a trailing
// dot is still the same host once its ASCII form is written
func TestScopeReadsTheKeywordAndTheRootDot(t *testing.T) {
	keyword, err := NewManager(nil, nil, "dn", false)
	require.NoError(t, err)
	link, err := url.Parse("https://大例子.中国/x")
	require.NoError(t, err)
	in, err := keyword.Validate(link, "例子.中国")
	require.NoError(t, err)
	require.True(t, in, "the dn keyword was read in ASCII and did not match the name")

	dotted, err := NewManager(nil, nil, "rdn", false)
	require.NoError(t, err)
	same, err := url.Parse("https://例子.中国/x")
	require.NoError(t, err)
	in, err = dotted.Validate(same, "例子.中国.")
	require.NoError(t, err)
	require.True(t, in, "a seed with a trailing dot was out of scope for itself")

	// the root dot can be written in the name's own script: the conversion turns
	// it into an ASCII dot after the host was read, so the root is trimmed again
	in, err = dotted.Validate(same, "例子.中国。")
	require.NoError(t, err)
	require.True(t, in, "a seed whose root dot is its own script's full stop was out of scope for itself")
}

// a host that carries an encoded delimiter is a name under another host, not a
// path on the target's host, so a rule anchored to the target's host must not
// accept it
func TestScopeDoesNotReadAnEncodedDelimiterAsAPath(t *testing.T) {
	manager, err := NewManager([]string{`^https://example\.com/`}, nil, "", false)
	require.NoError(t, err)

	parsed, err := url.Parse("https://example.com%252F.evil.com/x")
	require.NoError(t, err)
	in, err := manager.Validate(parsed, "example.com")
	require.NoError(t, err)
	require.False(t, in, "an encoded delimiter in the host was read as a path on the target's host")

	// the same link keeps the keyword in the name, which is what it is scoped by
	keyword, err := NewManager(nil, nil, "dn", false)
	require.NoError(t, err)
	in, err = keyword.Validate(parsed, "example.com")
	require.NoError(t, err)
	require.True(t, in, "a host carrying an encoded delimiter is still a name under its keyword")
}

// a rule written against an IPv6 target sees a url, so the other spellings of
// the host keep the brackets a literal needs
func TestScopeKeepsTheBracketsOfAnIPv6Host(t *testing.T) {
	manager, err := NewManager([]string{`^https://\[::1\]/`}, nil, "", false)
	require.NoError(t, err)

	parsed, err := url.Parse("https://[::1]/x")
	require.NoError(t, err)
	in, err := manager.Validate(parsed, "::1")
	require.NoError(t, err)
	require.True(t, in, "a rule on an IPv6 target did not match it")

	excluded, err := NewManager(nil, []string{`^https://::1/`}, "", false)
	require.NoError(t, err)
	in, err = excluded.Validate(parsed, "::1")
	require.NoError(t, err)
	require.True(t, in, "a rule on a bare IPv6 address matched a url that is not one")
}
