package utils

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// segmentPattern defines a regex pattern and its replacement placeholder
// for identifying variable path segments.
type segmentPattern struct {
	regex       *regexp.Regexp
	placeholder string
	// validate provides an additional check beyond the regex match.
	// When nil, the regex match alone is sufficient.
	validate func(string) bool
}

// containsHexLetter returns true if the string has at least one a-f/A-F character.
// Pure-numeric strings that happen to be ≥8 digits should fall through to
// timestamp/numeric patterns instead of matching as hex.
func containsHexLetter(s string) bool {
	for _, c := range s {
		if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			return true
		}
	}
	return false
}

// segmentPatterns are tested in order from most specific to most general.
// Each pattern is anchored (^...$) to match complete path segments only.
var segmentPatterns = []segmentPattern{
	{regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`), "{uuid}", nil},
	{regexp.MustCompile(`^[0-9a-fA-F]{64}$`), "{sha256}", containsHexLetter},
	{regexp.MustCompile(`^[0-9a-fA-F]{40}$`), "{sha1}", containsHexLetter},
	{regexp.MustCompile(`^[0-9a-fA-F]{32}$`), "{md5}", containsHexLetter},
	{regexp.MustCompile(`^[0-9a-fA-F]{24}$`), "{oid}", containsHexLetter},
	{regexp.MustCompile(`^[0-9a-fA-F]{8,}$`), "{hex}", containsHexLetter},
	{regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`), "{date}", nil},
	{regexp.MustCompile(`^\d{10}(\d{3})?$`), "{ts}", nil},
	{regexp.MustCompile(`^\d+$`), "{num}", nil},
}

// isHexOrDash reports whether every byte of segment is a hex digit or a dash.
func isHexOrDash(segment string) bool {
	for i := 0; i < len(segment); i++ {
		switch c := segment[i]; {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F', c == '-':
		default:
			return false
		}
	}
	return true
}

// normalizeSegment checks a single path segment against heuristic patterns.
// Returns the placeholder if matched, or the original segment if no pattern matches.
func normalizeSegment(segment string) (string, bool) {
	// every pattern is made of hex digits and dashes, so a segment holding any
	// other byte cannot match one. Most path segments are words, so this is the
	// check that decides them, without running nine expressions over the
	// segment.
	if !isHexOrDash(segment) {
		return segment, false
	}
	for _, p := range segmentPatterns {
		if p.regex.MatchString(segment) {
			if p.validate != nil && !p.validate(segment) {
				continue
			}
			return p.placeholder, true
		}
	}
	return segment, false
}

// FingerprintURL produces a structural fingerprint of the given URL by:
// 1. Replacing variable path segments (IDs, UUIDs, hashes, dates) with placeholders
// 2. Using the adaptive trie (if provided) to detect learned parameter positions
// 3. Dropping query parameter values, keeping only sorted keys
//
// When trie is nil, only Layer 1 regex-based normalization is applied.
func FingerprintURL(rawURL string, trie *PathTrie) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}

	path := u.Path
	if path == "" || path == "/" {
		return buildFingerprint(u, path)
	}

	// Split path into segments, preserving leading slash
	trimmed := strings.Trim(path, "/")
	if trimmed == "" {
		return buildFingerprint(u, "/")
	}
	segments := strings.Split(trimmed, "/")

	// Layer 1: heuristic regex normalization
	for i, seg := range segments {
		if placeholder, matched := normalizeSegment(seg); matched {
			segments[i] = placeholder
		}
	}

	// Layer 2: adaptive trie normalization
	if trie != nil {
		segments = trie.Fingerprint(u.Hostname(), segments)
	}

	fingerprintedPath := "/" + strings.Join(segments, "/")
	if strings.HasSuffix(path, "/") {
		fingerprintedPath += "/"
	}

	return buildFingerprint(u, fingerprintedPath)
}

// buildFingerprint reconstructs the URL with the fingerprinted path
// and sorted query keys (values dropped).
func buildFingerprint(u *url.URL, path string) string {
	var b strings.Builder
	if u.Scheme != "" {
		b.WriteString(u.Scheme)
		b.WriteString("://")
	}
	b.WriteString(u.Host)
	b.WriteString(path)

	if u.RawQuery != "" {
		keys := queryKeys(u.RawQuery)
		if len(keys) > 0 {
			b.WriteByte('?')
			b.WriteString(strings.Join(keys, "&"))
		}
	}

	return b.String()
}

// queryKeys returns the names of the parameters of a raw query, without
// repeats and sorted. It reads the names off the raw query instead of going
// through url.Values, which unescapes every value of every parameter to build
// values the fingerprint never looks at.
func queryKeys(rawQuery string) []string {
	// the query parser refuses a query past its limit of pairs, and a
	// fingerprint has to group a URL the way the crawl reads it: past that limit
	// the names are the ones the parser reports, which is what u.Query() gave
	// before this function read the query itself
	if strings.Count(rawQuery, "&") >= queryPairLimit {
		values, _ := url.ParseQuery(rawQuery)
		return sortedKeys(values)
	}
	keys := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)
	for rawQuery != "" {
		var pair string
		pair, rawQuery, _ = strings.Cut(rawQuery, "&")
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		// url.ParseQuery refuses a pair it cannot read, so a name it would have
		// dropped has to be dropped here too: a semicolon is not a separator
		// any more, and an escape that is not two hex digits is an error
		if strings.ContainsRune(pair, ';') || !hasValidEscapes(name) || !hasValidEscapes(value) {
			continue
		}
		if unescaped, err := url.QueryUnescape(name); err == nil {
			name = unescaped
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		keys = append(keys, name)
	}
	if len(keys) > 1 {
		sort.Strings(keys)
	}
	return keys
}

// queryPairLimit is the number of pairs url.ParseQuery reads before it gives up
// on a query, which net/url does not export.
const queryPairLimit = 10000

// sortedKeys returns the names of values in order.
func sortedKeys(values url.Values) []string {
	keys := make([]string, 0, len(values))
	for name := range values {
		keys = append(keys, name)
	}
	if len(keys) > 1 {
		sort.Strings(keys)
	}
	return keys
}

// hasValidEscapes reports whether every percent sign of s starts an escape of
// two hex digits, which is what url.QueryUnescape accepts. The check reads the
// string without decoding it, since the fingerprint never needs the value.
func hasValidEscapes(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) || !isHexDigit(s[i+1]) || !isHexDigit(s[i+2]) {
			return false
		}
		i += 2
	}
	return true
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}
