package utils

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// SourceMapAttribute marks a request for a source map that a script named,
// and the endpoints found in a source map's original sources.
const SourceMapAttribute = "sourcemap"

// The spec allows line comments (//[#@]) and block comments (/*[#@] ... */),
// including the legacy @ marker; the last comment wins.
var (
	sourceMappingURLLineRegex  = regexp.MustCompile(`^//[#@][ \t]*sourceMappingURL=([^\s'"]+)[ \t]*$`)
	sourceMappingURLBlockRegex = regexp.MustCompile(`^/\*[#@][ \t]*sourceMappingURL=([^\s'"]+?)[ \t]*\*/$`)
)

// SourceMapURL returns the source map location a script declares, from the
// SourceMap (or older X-SourceMap) header or else from its last
// sourceMappingURL comment. It may be relative or a data: URI.
func SourceMapURL(header http.Header, body string) string {
	if header != nil {
		for _, name := range []string{"SourceMap", "X-SourceMap"} {
			if value := strings.TrimSpace(header.Get(name)); value != "" {
				return value
			}
		}
	}
	return lastSourceMappingURL(body)
}

// lastSourceMappingURL scans body as JavaScript with the same rules the
// template-literal handling uses, so the contents of string, template and
// regex literals are skipped, and returns the URL of the last sourceMappingURL
// directive that sits alone on its line in a real comment.
func lastSourceMappingURL(body string) string {
	last := ""
	for i := 0; i < len(body); {
		if body[i] == '`' {
			end, _, _, _, _ := scanTemplate(body, i+1)
			if end < 0 {
				// no closing backtick: this is not a template literal
				i++
				continue
			}
			i = end + 1
			continue
		}
		if body[i] == '/' {
			next := skipNonCode(body, i)
			if next > i {
				if i+1 < len(body) && (body[i+1] == '/' || body[i+1] == '*') {
					if url, ok := directiveURL(body, i, next); ok {
						last = url
					}
				}
				i = next
				continue
			}
		} else if body[i] == '"' || body[i] == '\'' {
			if next := skipNonCode(body, i); next > i {
				i = next
				continue
			}
		}
		i++
	}
	return last
}

// directiveURL reports the URL when the comment body[start:end] is a
// sourceMappingURL directive alone on its line, apart from spaces and tabs.
func directiveURL(body string, start, end int) (string, bool) {
	lineStart := strings.LastIndexAny(body[:start], "\n\r") + 1
	if strings.Trim(body[lineStart:start], " \t") != "" {
		return "", false
	}
	re := sourceMappingURLLineRegex
	if body[start+1] == '*' {
		re = sourceMappingURLBlockRegex
		// a block comment may be followed by spaces or tabs before the line ends
		lineEnd := end
		for lineEnd < len(body) && body[lineEnd] != '\n' && body[lineEnd] != '\r' {
			lineEnd++
		}
		if strings.Trim(body[end:lineEnd], " \t") != "" {
			return "", false
		}
	}
	comment := strings.TrimRight(body[start:end], " \t\r")
	m := re.FindStringSubmatch(comment)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// DecodeSourceMapDataURI returns the source map inlined in a data: URI.
func DecodeSourceMapDataURI(uri string) ([]byte, bool) {
	if !strings.HasPrefix(strings.ToLower(uri), "data:") {
		return nil, false
	}
	meta, data, found := strings.Cut(uri[len("data:"):], ",")
	if !found {
		return nil, false
	}
	if strings.HasSuffix(strings.ToLower(meta), ";base64") {
		decoded, err := base64.StdEncoding.DecodeString(data)
		if err != nil {
			return nil, false
		}
		return decoded, true
	}
	decoded, err := url.PathUnescape(data)
	if err != nil {
		return nil, false
	}
	return []byte(decoded), true
}

type sourceMap struct {
	SourcesContent []*string `json:"sourcesContent"`
	Sections       []struct {
		Map *sourceMap `json:"map"`
	} `json:"sections"`
}

// StripSourceMapXSSI removes the optional XSSI protection prefix defined by
// the Source Map specification (")]}'" or ")]}" followed by a line break).
func StripSourceMapXSSI(data []byte) []byte {
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte(")]}'")) {
		trimmed = trimmed[4:]
	} else if bytes.HasPrefix(trimmed, []byte(")]}")) {
		trimmed = trimmed[3:]
	} else {
		return data
	}
	if bytes.HasPrefix(trimmed, []byte("\r\n")) {
		return bytes.TrimSpace(trimmed[2:])
	}
	if bytes.HasPrefix(trimmed, []byte("\n")) || bytes.HasPrefix(trimmed, []byte("\r")) {
		return bytes.TrimSpace(trimmed[1:])
	}
	return data
}

// SourceMapContents returns the original sources embedded in a source map,
// including those of an index map's sections. A map without sourcesContent
// only lists file names, so it yields nothing.
func SourceMapContents(data []byte) ([]string, error) {
	var sm sourceMap
	if err := json.Unmarshal(StripSourceMapXSSI(data), &sm); err != nil {
		return nil, err
	}
	return sm.contents(), nil
}

func (sm *sourceMap) contents() []string {
	var contents []string
	for _, content := range sm.SourcesContent {
		if content != nil && *content != "" {
			contents = append(contents, *content)
		}
	}
	for _, section := range sm.Sections {
		if section.Map != nil {
			contents = append(contents, section.Map.contents()...)
		}
	}
	return contents
}
