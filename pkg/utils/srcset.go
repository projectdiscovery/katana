package utils

import "strings"

// asciiWhitespace is the set of space characters the HTML standard skips
// around the candidates of a srcset attribute.
const asciiWhitespace = " \t\n\r\f"

// ParseSRCSetTag parses a srcset attribute value and returns the URLs it
// holds, following the "parse a srcset attribute" algorithm of the HTML
// standard.
//
// A candidate starts after any run of whitespace and separator commas, and its
// URL runs up to the next space. When the URL ends with a comma the candidate
// carries no descriptor and the next one starts right after it. Otherwise the
// descriptor that follows the URL ends at the first comma outside parentheses,
// and the next candidate starts after that comma. So a comma inside a URL or
// inside a descriptor stays where it is, the whitespace a page may put before
// the separating comma does not drop the candidate, and a separator comma can
// never end up as part of a URL.
func ParseSRCSetTag(value string) []string {
	var urls []string
	rest := value
	for {
		// The standard skips whitespace and separator commas together, so an empty
		// entry (a leading, doubled or whitespace-only candidate) cannot become a
		// URL of its own.
		rest = strings.TrimLeft(rest, asciiWhitespace+",")
		if rest == "" {
			return urls
		}

		end := strings.IndexAny(rest, asciiWhitespace)
		if end < 0 {
			end = len(rest)
		}
		url := rest[:end]
		rest = rest[end:]

		if strings.HasSuffix(url, ",") {
			url = strings.TrimRight(url, ",")
		} else {
			rest = skipDescriptor(rest)
		}
		if url == "" {
			continue
		}
		urls = append(urls, url)
	}
}

// skipDescriptor returns the part of rest that follows the descriptor of a
// srcset candidate. The descriptor ends at the first comma outside parentheses,
// or with the value itself.
func skipDescriptor(rest string) string {
	depth := 0
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				return rest[i+1:]
			}
		}
	}
	return ""
}
