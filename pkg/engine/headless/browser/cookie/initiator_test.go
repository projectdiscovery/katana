package cookie

import "testing"

func ruleWith(domains, excluded []string) CookieConsentBlockRequest {
	rule := CookieConsentBlockRequest{}
	rule.Condition.URLFilter = "/consent.js"
	rule.Condition.InitiatorDomains = domains
	rule.Condition.ExcludedInitiatorDomains = excluded
	return rule
}

func TestMatchInitiatorDomainBoundary(t *testing.T) {
	for _, tc := range []struct {
		initiator string
		want      bool
	}{
		{"https://bt.com", true},
		{"https://sub.bt.com", true},
		{"https://deep.sub.bt.com", true},
		{"https://bt.com:8443", true},
		{"https://notbt.com", false},
		{"https://bt.com.evil.com", false},
		{"https://evil.com/?bt.com", false},
		{"null", false},
		{"", false},
	} {
		rule := ruleWith([]string{"bt.com"}, nil)
		got := matchesRule(rule, "https://cdn.example/consent.js", "script", tc.initiator)
		if got != tc.want {
			t.Errorf("initiator %q: blocked=%v, want %v", tc.initiator, got, tc.want)
		}
	}
}

func TestMatchInitiatorDomainExclusionBoundary(t *testing.T) {
	// "notccm19.de" merely ends with the rule domain: it must not be
	// excluded, so the consent request is still blocked there.
	rule := ruleWith(nil, []string{"ccm19.de"})
	if !matchesRule(rule, "https://cdn.example/consent.js", "script", "https://notccm19.de") {
		t.Error("notccm19.de must not hit the ccm19.de exclusion")
	}
	if matchesRule(rule, "https://cdn.example/consent.js", "script", "https://app.ccm19.de") {
		t.Error("app.ccm19.de must hit the ccm19.de exclusion")
	}
}

func TestMatchInitiatorDomainFullURLRule(t *testing.T) {
	// Some rules carry a full origin instead of a bare domain.
	rule := ruleWith(nil, []string{"https://www.lumise.se/"})
	if matchesRule(rule, "https://cdn.example/consent.js", "script", "https://www.lumise.se") {
		t.Error("the exact origin of a full-URL rule must match")
	}
	if !matchesRule(rule, "https://cdn.example/consent.js", "script", "https://cdn.lumise.se") {
		t.Error("a full-URL rule must not cover sibling subdomains")
	}
}
