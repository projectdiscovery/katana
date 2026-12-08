package utils

import (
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

// The spec also allows the legacy //@ form, and the last comment wins.
var sourceMappingURLRegex = regexp.MustCompile(`(?m)^[ \t]*//[#@][ \t]*sourceMappingURL=([^\s'"]+)[ \t]*\r?$`)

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
	matches := sourceMappingURLRegex.FindAllStringSubmatch(body, -1)
	if len(matches) == 0 {
		return ""
	}
	return matches[len(matches)-1][1]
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

// SourceMapContents returns the original sources embedded in a source map,
// including those of an index map's sections. A map without sourcesContent
// only lists file names, so it yields nothing.
func SourceMapContents(data []byte) ([]string, error) {
	var sm sourceMap
	if err := json.Unmarshal(data, &sm); err != nil {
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
