package utils

import (
	"fmt"
	"strings"

	"github.com/lukasbob/srcset"
	"github.com/projectdiscovery/gologger"
	urlutil "github.com/projectdiscovery/utils/url"
)

// IsURL returns true if a provided string is URL
func IsURL(url string) bool {
	if value, err := urlutil.Parse(url); err == nil {
		return value.Hostname() != ""
	} else {
		gologger.Debug().Msgf("IsURL: failed to parse url %v got %v", url, err)
	}
	return false
}

// ParseSRCSetTag parses srcset tag returning found URLs
func ParseSRCSetTag(value string) []string {
	set := srcset.Parse(value)
	values := make([]string, 0, len(set))
	for _, item := range set {
		values = append(values, item.URL)
	}
	return values
}

// ParseLinkTag parses a Link header value (RFC 8288) returning the link targets.
//
// Each link-value is a <target> followed by optional ;-separated parameters,
// and link-values are separated by commas. Commas and semicolons are legal
// inside the <target> and inside quoted parameter values, so the value is
// scanned rather than split on those characters.
func ParseLinkTag(value string) []string {
	urls := make([]string, 0)
	unclosed := false

	for i := 0; i < len(value); {
		start := strings.IndexByte(value[i:], '<')
		if start == -1 {
			break
		}
		start += i + 1
		end := strings.IndexByte(value[start:], '>')
		if end == -1 {
			break
		}
		end += start
		// a '<' before the closing '>' means the earlier bracket was never
		// closed, so the target starts at the last one
		if lt := strings.LastIndexByte(value[start:end], '<'); lt != -1 {
			start += lt + 1
		}
		// an empty target is a valid URI reference (the current document)
		urls = append(urls, strings.TrimSpace(value[start:end]))

		// skip the parameters up to the comma that ends this link-value,
		// ignoring commas inside quoted strings
		i = end + 1
		// once a quote has no closing quote, no later quote can have one
		// either, so the rest of the value is scanned for commas only
	scan:
		for ; i < len(value); i++ {
			switch value[i] {
			case '"':
				// a quote that is never closed is not a quoted string, so it
				// must not hide the separator or the links that follow
				if unclosed {
					break
				}
				if q := closingQuote(value, i+1); q != -1 {
					i = q
				} else {
					unclosed = true
				}
			case ',':
				i++
				break scan
			}
		}
	}
	return urls
}

// closingQuote returns the index of the quote that closes a quoted string whose
// content starts at from, or -1 when there is none.
func closingQuote(value string, from int) int {
	for j := from; j < len(value); j++ {
		switch value[j] {
		case '\\':
			j++
		case '"':
			return j
		}
	}
	return -1
}


// refreshURLKeyword returns the start of the "url" keyword in a refresh
// value, or -1. The keyword is matched case-insensitively and only where it
// does not continue a longer word: "curl=/x" or "noturl=/y" carry no url
// keyword, and a browser does not follow them.
func refreshURLKeyword(value string) int {
	lower := strings.ToLower(value)
	for i := 0; i+len("url") <= len(lower); i++ {
		if lower[i:i+len("url")] != "url" {
			continue
		}
		if i > 0 && isASCIILetterOrDigit(lower[i-1]) {
			continue
		}
		return i
	}
	return -1
}

// isASCIILetterOrDigit reports whether b is an ASCII letter or digit, the
// characters that would make "url" part of a longer word.
func isASCIILetterOrDigit(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// ParseRefreshTag parses refresh tag values returning found urls
//
// The "url" keyword is matched case-insensitively, whitespace around "=" is
// allowed and the target may be wrapped in single or double quotes, as in
// "0; URL='/next'".
func ParseRefreshTag(value string) string {
	idx := refreshURLKeyword(value)
	if idx == -1 {
		return ""
	}
	chunk := strings.TrimSpace(value[idx+len("url"):])
	if !strings.HasPrefix(chunk, "=") {
		return ""
	}
	chunk = strings.TrimSpace(chunk[1:])
	if chunk != "" && (chunk[0] == '"' || chunk[0] == '\'') {
		quote := chunk[0]
		chunk = chunk[1:]
		if end := strings.IndexByte(chunk, quote); end != -1 {
			chunk = chunk[:end]
		}
	}
	chunk = strings.TrimSuffix(chunk, ";")
	return chunk
}

// WebUserAgent returns the chrome-web user agent
func WebUserAgent() string {
	return "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/113.0.0.0 Safari/537.36"
}

func FlattenHeaders(headers map[string][]string) map[string]string {
	h := make(map[string]string)
	for k, v := range headers {
		h[k] = strings.Join(v, ";")
	}
	return h
}

// ReplaceAllQueryParam replaces all the query param with the given value
func ReplaceAllQueryParam(reqUrl, val string) string {
	u, err := urlutil.Parse(reqUrl)
	if err != nil {
		return reqUrl
	}
	params := u.Query()
	params.Iterate(func(key string, value []string) bool {
		params.Set(key, "")
		return true
	})
	u.RawQuery = params.Encode()
	return u.String()
}

// ExtractParentPaths returns all path directories for a given URL
func ExtractParentPaths(rawurl string) []string {
	u, err := urlutil.Parse(rawurl)
	if err != nil {
		return nil
	}
	path := u.Path
	if path == "" || path == "/" {
		return nil
	}

	path = strings.Trim(path, "/")
	parts := strings.Split(path, "/")
	if len(parts) == 0 {
		return nil
	}
	urls := []string{}
	for i := len(parts) - 1; i > 0; i-- {
		if parentPath := strings.Join(parts[:i], "/"); parentPath != "" {
			urls = append(urls, fmt.Sprintf("%s://%s/%s", u.Scheme, u.Host, parentPath))
		}
	}
	return urls
}
