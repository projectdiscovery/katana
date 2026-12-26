package output

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/navigation"
)

func fieldValues(u, field string) []string {
	var out []string
	for _, f := range formatField(&Result{Request: &navigation.Request{URL: u}}, field) {
		out = append(out, f.value)
	}
	return out
}

// A host without a registrable domain (an IP, localhost) has no rdn: the field
// is left out, like the other fields that do not apply, not printed as a blank line.
func TestRdnFieldSkippedWithoutRegistrableDomain(t *testing.T) {
	for _, u := range []string{"http://127.0.0.1:8080/a", "http://[::1]/a", "http://localhost/a"} {
		if got := fieldValues(u, "rdn"); len(got) != 0 {
			t.Errorf("rdn for %s = %q, want no value", u, got)
		}
	}
	if got := fieldValues("https://www.example.co.uk/a", "rdn"); len(got) != 1 || got[0] != "example.co.uk" {
		t.Errorf("rdn = %q", got)
	}
}

// qpath and ufile keep the URL escaping, so the value stays one valid token
// that can be requested again.
func TestEscapedPathFieldsStayEscaped(t *testing.T) {
	u := "https://example.com/a%20b.html?x=1"
	if got := fieldValues(u, "ufile"); len(got) != 1 || got[0] != u {
		t.Errorf("ufile = %q, want %q", got, u)
	}
	if got := fieldValues(u, "qpath"); len(got) != 1 || got[0] != "/a%20b.html?x=1" {
		t.Errorf("qpath = %q, want /a%%20b.html?x=1", got)
	}
}

// An escaped fragment is kept as written, not escaped a second time.
func TestUfileKeepsEscapedFragment(t *testing.T) {
	u := "https://example.com/a.html#section%201"
	if got := fieldValues(u, "ufile"); len(got) != 1 || got[0] != u {
		t.Errorf("ufile = %q, want %q", got, u)
	}
}

func TestUdirKeepsEscapedPathSegments(t *testing.T) {
	u := "https://example.com/a%2Fb%20c/report.html?x=1#top"
	if got := fieldValues(u, "udir"); len(got) != 1 || got[0] != "https://example.com/a%2Fb%20c/" {
		t.Errorf("udir = %q, want https://example.com/a%%2Fb%%20c/", got)
	}
	u = "https://example.com/a%2Fb.html"
	if got := fieldValues(u, "udir"); len(got) != 0 {
		t.Errorf("udir = %q, want no directory", got)
	}
}
