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
	// Without the directive text anywhere in the script there is nothing to
	// find, so the scan is skipped.
	if !strings.Contains(body, "sourceMappingURL=") {
		return ""
	}
	return newJSLexer(body).lastDirective()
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
