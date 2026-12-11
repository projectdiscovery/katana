package utils

import (
	"encoding/json"
	"strings"
)

// ParseCSPReportURIs returns the report-uri targets of a Content-Security-Policy
// value. A header can join several policies with commas.
func ParseCSPReportURIs(policy string) []string {
	var uris []string
	for _, p := range strings.Split(policy, ",") {
		for _, directive := range strings.Split(p, ";") {
			fields := strings.Fields(directive)
			if len(fields) < 2 || !strings.EqualFold(fields[0], "report-uri") {
				continue
			}
			uris = append(uris, fields[1:]...)
		}
	}
	return uris
}

// ParseReportToURLs returns the endpoint URLs of a Report-To header, a
// comma separated list of JSON objects.
func ParseReportToURLs(header string) []string {
	var groups []struct {
		Endpoints []struct {
			URL string `json:"url"`
		} `json:"endpoints"`
	}
	if err := json.Unmarshal([]byte("["+header+"]"), &groups); err != nil {
		return nil
	}
	var urls []string
	for _, group := range groups {
		for _, endpoint := range group.Endpoints {
			if endpoint.URL != "" {
				urls = append(urls, endpoint.URL)
			}
		}
	}
	return urls
}

// ParseReportingEndpoints returns the URLs of a Reporting-Endpoints header,
// a structured field dictionary of name="url" members.
func ParseReportingEndpoints(header string) []string {
	var urls []string
	for _, member := range strings.Split(header, ",") {
		_, value, ok := strings.Cut(member, "=")
		if !ok {
			continue
		}
		// parameters after ';' qualify the member and are not part of the URL
		value, _, _ = strings.Cut(value, ";")
		value = strings.TrimSpace(value)
		if len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
			continue
		}
		if value = value[1 : len(value)-1]; value != "" {
			urls = append(urls, value)
		}
	}
	return urls
}
