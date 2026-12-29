package utils

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// openAPIValue is a scalar as the document writes it. Decoded into any, an
// unquoted YAML date becomes a time.Time and 1.0 the float 1, neither of which
// is the text the path needs. A map or list is left empty.
type openAPIValue string

// UnmarshalYAML keeps the text of a scalar node.
func (v *openAPIValue) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		*v = openAPIValue(node.Value)
	}
	return nil
}

type openAPISchema struct {
	Example openAPIValue   `yaml:"example"`
	Default openAPIValue   `yaml:"default"`
	Enum    []openAPIValue `yaml:"enum"`
}

type openAPIParameter struct {
	Ref      string         `yaml:"$ref"`
	Name     string         `yaml:"name"`
	In       string         `yaml:"in"`
	Example  openAPIValue   `yaml:"example"`
	XExample openAPIValue   `yaml:"x-example"`
	Default  openAPIValue   `yaml:"default"`
	Enum     []openAPIValue `yaml:"enum"`
	Schema   *openAPISchema `yaml:"schema"`
}

type openAPIServerVariable struct {
	Default *string `yaml:"default"`
}

type openAPIServer struct {
	URL       string                           `yaml:"url"`
	Variables map[string]openAPIServerVariable `yaml:"variables"`
}

type openAPIOperation struct {
	Parameters []openAPIParameter `yaml:"parameters"`
}

type openAPIPathItem struct {
	Parameters []openAPIParameter `yaml:"parameters"`
	Get        *openAPIOperation  `yaml:"get"`
}

type openAPISpec struct {
	OpenAPI    string                      `yaml:"openapi"`
	Swagger    string                      `yaml:"swagger"`
	BasePath   string                      `yaml:"basePath"`
	Servers    []openAPIServer             `yaml:"servers"`
	Parameters map[string]openAPIParameter `yaml:"parameters"`
	Components struct {
		Parameters map[string]openAPIParameter `yaml:"parameters"`
	} `yaml:"components"`
	Paths map[string]openAPIPathItem `yaml:"paths"`
}

var (
	pathTemplateRegex   = regexp.MustCompile(`\{([^{}/]+)\}`)
	serverVariableRegex = regexp.MustCompile(`\{([^{}]+)\}`)
	// a surrogate, with its other half if there is one, or any other escape, so
	// that the slash in `\\/` is not taken for an escaped one
	jsonEscapeRegex = regexp.MustCompile(`\\u[dD][89a-fA-F][0-9a-fA-F]{2}(?:\\u[dD][c-fC-F][0-9a-fA-F]{2})?|\\.`)
)

// OpenAPIEndpoints returns the GET endpoints that a Swagger 2.0 or OpenAPI 3
// document (JSON or YAML) describes, prefixed with its basePath or first
// server URL. Path templates are filled from the spec's example, default or
// enum values; a path with a parameter the spec gives no value for is left
// out rather than guessed. Other methods are not returned, since requesting
// them could change data on the target.
func OpenAPIEndpoints(data []byte) ([]string, bool) {
	var spec openAPISpec
	if err := yaml.Unmarshal(normalizeJSONEscapes(data), &spec); err != nil {
		return nil, false
	}
	if (spec.OpenAPI == "" && spec.Swagger == "") || len(spec.Paths) == 0 {
		return nil, false
	}
	rawPrefix, ok := spec.prefix()
	if !ok {
		return nil, true
	}
	prefix := strings.TrimSuffix(rawPrefix, "/")

	var endpoints []string
	for path, item := range spec.Paths {
		if item.Get == nil || !strings.HasPrefix(path, "/") {
			continue
		}
		values := pathValues(spec.mergeParameters(item.Parameters, item.Get.Parameters))
		filled, ok := fillPathTemplate(path, values)
		if !ok {
			continue
		}
		endpoints = append(endpoints, prefix+filled)
	}
	sort.Strings(endpoints)
	return endpoints, true
}

// normalizeJSONEscapes replaces the string escapes of a JSON document that the
// YAML decoder rejects: "\/", which PHP's json_encode writes for every slash,
// and surrogates such as "\ud83d\ude80". Everything else is left as written.
func normalizeJSONEscapes(data []byte) []byte {
	if !json.Valid(data) {
		return data
	}
	return jsonEscapeRegex.ReplaceAllFunc(data, func(escape []byte) []byte {
		switch {
		case escape[1] == '/':
			return []byte("/")
		case len(escape) > 2:
			var decoded string
			if err := json.Unmarshal([]byte(`"`+string(escape)+`"`), &decoded); err == nil {
				return []byte(decoded)
			}
		}
		return escape
	})
}

func (s *openAPISpec) prefix() (string, bool) {
	if s.Swagger != "" {
		return s.BasePath, true
	}
	if len(s.Servers) == 0 {
		return "", true
	}
	srv := s.Servers[0]
	if !strings.ContainsAny(srv.URL, "{}") {
		return srv.URL, true
	}
	ok := true
	resolved := serverVariableRegex.ReplaceAllStringFunc(srv.URL, func(match string) string {
		name := match[1 : len(match)-1]
		variable, found := srv.Variables[name]
		if !found || variable.Default == nil {
			ok = false
			return match
		}
		return *variable.Default
	})
	if !ok || strings.ContainsAny(resolved, "{}") {
		return "", false
	}
	return resolved, true
}

type openAPIParamKey struct {
	name string
	in   string
}

func (s *openAPISpec) mergeParameters(pathParams, opParams []openAPIParameter) []openAPIParameter {
	merged := make(map[openAPIParamKey]openAPIParameter, len(pathParams)+len(opParams))
	for _, raw := range pathParams {
		param, ok := s.resolveParameter(raw)
		if !ok || param.Name == "" || param.In == "" {
			continue
		}
		merged[openAPIParamKey{name: param.Name, in: param.In}] = param
	}
	for _, raw := range opParams {
		param, ok := s.resolveParameter(raw)
		if !ok || param.Name == "" || param.In == "" {
			continue
		}
		merged[openAPIParamKey{name: param.Name, in: param.In}] = param
	}
	result := make([]openAPIParameter, 0, len(merged))
	for _, param := range merged {
		result = append(result, param)
	}
	return result
}

func (s *openAPISpec) resolveParameter(param openAPIParameter) (openAPIParameter, bool) {
	if param.Ref == "" {
		return param, true
	}
	seen := map[string]bool{}
	current := param
	for current.Ref != "" {
		if seen[current.Ref] {
			return openAPIParameter{}, false
		}
		seen[current.Ref] = true
		var (
			next  openAPIParameter
			found bool
		)
		switch {
		case strings.HasPrefix(current.Ref, "#/components/parameters/"):
			key := unescapeJSONPointer(strings.TrimPrefix(current.Ref, "#/components/parameters/"))
			next, found = s.Components.Parameters[key]
		case strings.HasPrefix(current.Ref, "#/parameters/"):
			key := unescapeJSONPointer(strings.TrimPrefix(current.Ref, "#/parameters/"))
			next, found = s.Parameters[key]
		}
		if !found {
			return openAPIParameter{}, false
		}
		current = next
	}
	return current, true
}

func unescapeJSONPointer(token string) string {
	token = strings.ReplaceAll(token, "~1", "/")
	return strings.ReplaceAll(token, "~0", "~")
}

func pathValues(parameters []openAPIParameter) map[string]string {
	values := map[string]string{}
	for _, parameter := range parameters {
		if parameter.In != "path" || parameter.Name == "" {
			continue
		}
		if value, ok := parameter.value(); ok {
			values[parameter.Name] = value
		}
	}
	return values
}

func (p *openAPIParameter) value() (string, bool) {
	candidates := []openAPIValue{p.Example, p.XExample, p.Default, first(p.Enum)}
	if p.Schema != nil {
		candidates = append(candidates, p.Schema.Example, p.Schema.Default, first(p.Schema.Enum))
	}
	for _, candidate := range candidates {
		if candidate != "" {
			return string(candidate), true
		}
	}
	return "", false
}

func first(values []openAPIValue) openAPIValue {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func fillPathTemplate(path string, values map[string]string) (string, bool) {
	ok := true
	filled := pathTemplateRegex.ReplaceAllStringFunc(path, func(match string) string {
		value, found := values[match[1:len(match)-1]]
		if !found {
			ok = false
			return match
		}
		return url.PathEscape(value)
	})
	return filled, ok
}
