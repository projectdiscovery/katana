package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseCSPReportURIs(t *testing.T) {
	require.Equal(t, []string{"/csp/a", "https://r.example/b"},
		ParseCSPReportURIs("default-src 'self'; REPORT-URI /csp/a  https://r.example/b ; report-to grp"))
	require.Equal(t, []string{"/one", "/two"},
		ParseCSPReportURIs("script-src 'none'; report-uri /one, img-src *; report-uri /two"))
	require.Empty(t, ParseCSPReportURIs("default-src 'self'; report-uri"))
	require.Empty(t, ParseCSPReportURIs("default-src 'self'; report-to grp"))
}

func TestParseReportToURLs(t *testing.T) {
	require.Equal(t, []string{"/r/one", "https://r.example/two", "https://r.example/three"}, ParseReportToURLs(
		`{"group":"a","max_age":10,"endpoints":[{"url":"/r/one"}]}, {"group":"b","max_age":10,"endpoints":[{"url":"https://r.example/two"},{"url":"https://r.example/three"}]}`))
	require.Empty(t, ParseReportToURLs(`not json`))
	require.Empty(t, ParseReportToURLs(`{"group":"a","endpoints":[{"url":""}]}`))
}

func TestParseReportingEndpoints(t *testing.T) {
	require.Equal(t, []string{"/r/main", "https://r.example/other"},
		ParseReportingEndpoints(`main="/r/main", other="https://r.example/other";x=1, bad=token, empty=""`))
	require.Empty(t, ParseReportingEndpoints(``))
	require.Equal(t, []string{"/r?ids=1,2", "/r;v=1", "/ok"},
		ParseReportingEndpoints(`main="/r?ids=1,2", semi="/r;v=1";p=1, other="/ok"`), "delimiters inside the quoted URL are kept")
	require.Equal(t, []string{"/a", "/b"},
		ParseReportingEndpoints(`main="/a";p="x,y";q="/metadata", other="/b"`), "commas inside quoted parameter values do not split members")
	require.Equal(t, []string{"/a"},
		ParseReportingEndpoints(`flag;p="/bad", main="/a"`), "parameters on bare/boolean members are not endpoint assignments")
}
