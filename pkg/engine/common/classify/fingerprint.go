package classify

import (
	"net/url"
	"strings"

	"github.com/projectdiscovery/katana/pkg/similarity"
)

// shingleWidth is how many tokens one feature of the fingerprint covers. Four
// tokens are long enough that two pages built from different templates do not
// share many features, and short enough that a template stays recognisable
// when a line of it changes.
const shingleWidth = 4

// fingerprint reduces a body to a simhash over the shingles of its text with
// the request taken out, and returns how many tokens it was built from. Taking
// the request out is what lets a template that echoes the path it was asked for
// ("Nothing here: /a" against "Nothing here: /b") reduce to one fingerprint.
func fingerprint(requestURL, body string) (uint64, int) {
	tokens := strings.Fields(templateText(requestURL, body))
	if len(tokens) == 0 {
		return 0, 0
	}
	features := make([]string, 0, len(tokens))
	if len(tokens) < shingleWidth {
		features = append(features, strings.Join(tokens, " "))
		return similarity.SimHash64(features), len(tokens)
	}
	for i := 0; i+shingleWidth <= len(tokens); i++ {
		features = append(features, strings.Join(tokens[i:i+shingleWidth], " "))
	}
	return similarity.SimHash64(features), len(tokens)
}

// templateText is the body as a template: lower cased, with the URL that was
// requested taken out wherever the document repeats it, and with runs of
// whitespace collapsed so indentation does not change the fingerprint.
func templateText(requestURL, body string) string {
	text := strings.ToLower(body)
	for _, needle := range requestForms(requestURL) {
		if needle == "" {
			continue
		}
		text = strings.ReplaceAll(text, strings.ToLower(needle), " ")
	}
	return collapseSpaces(text)
}

// requestForms are the spellings of the requested URL a document may carry: the
// URL as it was requested, its path, its path with the query, and each of those
// percent-encoded, which is what an error page puts in a link.
func requestForms(requestURL string) []string {
	parsed, err := url.Parse(requestURL)
	if err != nil || parsed.Path == "" {
		return []string{requestURL}
	}
	forms := []string{requestURL, parsed.Path, parsed.RequestURI(), parsed.EscapedPath()}
	if parsed.RawQuery != "" {
		forms = append(forms, "?"+parsed.RawQuery, url.QueryEscape(parsed.RequestURI()), url.QueryEscape(parsed.Path))
	}
	// the path is what a template echoes, and a short path such as "/a" is a
	// substring of half the document; the form is only used when it is long
	// enough to be the request rather than a letter.
	kept := forms[:0]
	for _, form := range forms {
		if len(form) >= 4 {
			kept = append(kept, form)
		}
	}
	if len(kept) == 0 {
		return []string{requestURL}
	}
	return kept
}

// collapseSpaces replaces every run of whitespace with a single space.
func collapseSpaces(text string) string {
	var builder strings.Builder
	builder.Grow(len(text))
	space := false
	for _, r := range text {
		if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
			if !space {
				builder.WriteByte(' ')
				space = true
			}
			continue
		}
		space = false
		builder.WriteRune(r)
	}
	return builder.String()
}

// hammingDistance is the number of bits two fingerprints differ in.
func hammingDistance(a, b uint64) int {
	return similarity.HammingDistance(a, b)
}
