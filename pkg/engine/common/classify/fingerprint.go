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

// tokenPunctuation is what a token may carry around a path it echoes.
const tokenPunctuation = ".,;:!?\"'()[]{}<>`"

// minInlineRequest is the shortest spelling of the request that is taken out
// wherever it appears rather than only as a whole token.
const minInlineRequest = 4

// templateText is the body as a template: lower cased, with the URL that was
// requested taken out wherever the document repeats it, and with runs of
// whitespace collapsed so indentation does not change the fingerprint.
func templateText(requestURL, body string) string {
	text := strings.ToLower(body)
	short := make(map[string]struct{})
	for _, needle := range requestForms(requestURL) {
		if needle == "" {
			continue
		}
		needle = strings.ToLower(needle)
		// a long spelling is taken out wherever it appears, which is how a path
		// echoed inside an attribute or a sentence goes; a short one, such as a
		// one-letter path, is a substring of half the document, so it is taken
		// out only as a token of its own
		if len(needle) >= minInlineRequest {
			text = strings.ReplaceAll(text, needle, " ")
			continue
		}
		short[needle] = struct{}{}
	}
	if len(short) > 0 {
		fields := strings.Fields(text)
		for i, field := range fields {
			// a path echoed inside a sentence carries the punctuation around
			// it, which is not part of the path
			if _, ok := short[strings.Trim(field, tokenPunctuation)]; ok {
				fields[i] = ""
			}
		}
		text = strings.Join(fields, " ")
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
	forms := []string{
		requestURL,
		parsed.Path,
		parsed.RequestURI(),
		parsed.EscapedPath(),
		// an error page that echoes the request puts it in a link, where the
		// path is percent-encoded whether or not the request carried a query
		url.QueryEscape(parsed.Path),
		url.QueryEscape(parsed.RequestURI()),
	}
	if parsed.RawQuery != "" {
		forms = append(forms, "?"+parsed.RawQuery)
	}
	return forms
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
