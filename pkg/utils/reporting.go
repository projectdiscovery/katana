package utils

import (
	"encoding/json"
	"strings"
)

// ParseCSPReportURIs returns the report-uri targets of a Content-Security-Policy
// value. A header can join several policies with commas.
func ParseCSPReportURIs(policy string) []string {
	var uris []string
	for p := range strings.SplitSeq(policy, ",") {
		for directive := range strings.SplitSeq(p, ";") {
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
// a structured field dictionary of name="url" members. The URL is a quoted
// string, so a comma or semicolon inside it does not end the member.
func ParseReportingEndpoints(header string) []string {
	var urls []string
	for rest := header; rest != ""; {
		var member string
		member, rest = splitDictionaryMember(rest)
		member = strings.TrimLeft(member, " \t")
		if member == "" {
			continue
		}
		sep := strings.IndexAny(member, "=;")
		if sep < 0 || member[sep] != '=' {
			// bare/boolean member (optionally with ;params), not an endpoint assignment
			continue
		}
		after := strings.TrimLeft(member[sep+1:], " \t")
		if !strings.HasPrefix(after, `"`) {
			continue
		}
		value, _, closed := quotedString(after[1:])
		if !closed {
			break
		}
		if value != "" {
			urls = append(urls, value)
		}
	}
	return urls
}

// splitDictionaryMember splits off the first comma-delimited member of a
// structured field dictionary, ignoring commas inside quoted strings.
func splitDictionaryMember(s string) (member, rest string) {
	inQuotes := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if inQuotes && i+1 < len(s) {
				i++
			}
		case '"':
			inQuotes = !inQuotes
		case ',':
			if !inQuotes {
				return s[:i], s[i+1:]
			}
		}
	}
	return s, ""
}

// quotedString reads a structured field string body up to its closing quote,
// undoing backslash escapes, and returns the text after the quote.
func quotedString(s string) (value, rest string, closed bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
		case '"':
			return b.String(), s[i+1:], true
		default:
			b.WriteByte(s[i])
		}
	}
	return "", "", false
}
