package utils

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type openAPISchema struct {
	Example any   `yaml:"example"`
	Default any   `yaml:"default"`
	Enum    []any `yaml:"enum"`
}

type openAPIParameter struct {
	Name     string         `yaml:"name"`
	In       string         `yaml:"in"`
	Example  any            `yaml:"example"`
	XExample any            `yaml:"x-example"`
	Default  any            `yaml:"default"`
	Enum     []any          `yaml:"enum"`
	Schema   *openAPISchema `yaml:"schema"`
}

type openAPIOperation struct {
	Parameters []openAPIParameter `yaml:"parameters"`
}

type openAPIPathItem struct {
	Parameters []openAPIParameter `yaml:"parameters"`
	Get        *openAPIOperation  `yaml:"get"`
}

type openAPISpec struct {
	OpenAPI  string `yaml:"openapi"`
	Swagger  string `yaml:"swagger"`
	BasePath string `yaml:"basePath"`
	Servers  []struct {
		URL string `yaml:"url"`
	} `yaml:"servers"`
	Paths map[string]openAPIPathItem `yaml:"paths"`
}

var pathTemplateRegex = regexp.MustCompile(`\{([^{}/]+)\}`)

// OpenAPIEndpoints returns the GET endpoints that a Swagger 2.0 or OpenAPI 3
// document (JSON or YAML) describes, prefixed with its basePath or first
// server URL. Path templates are filled from the spec's example, default or
// enum values; a path with a parameter the spec gives no value for is left
// out rather than guessed. Other methods are not returned, since requesting
// them could change data on the target.
func OpenAPIEndpoints(data []byte) ([]string, bool) {
	var spec openAPISpec
	if err := yaml.Unmarshal(data, &spec); err != nil {
		return nil, false
	}
	if (spec.OpenAPI == "" && spec.Swagger == "") || len(spec.Paths) == 0 {
		return nil, false
	}
	prefix := strings.TrimSuffix(spec.prefix(), "/")

	var endpoints []string
	for path, item := range spec.Paths {
		if item.Get == nil || !strings.HasPrefix(path, "/") {
			continue
		}
		values := pathValues(item.Parameters)
		for name, value := range pathValues(item.Get.Parameters) {
			values[name] = value
		}
		filled, ok := fillPathTemplate(path, values)
		if !ok {
			continue
		}
		endpoints = append(endpoints, prefix+filled)
	}
	sort.Strings(endpoints)
	return endpoints, true
}

func (s *openAPISpec) prefix() string {
	if s.Swagger != "" {
		return s.BasePath
	}
	if len(s.Servers) == 0 || strings.Contains(s.Servers[0].URL, "{") {
		// a server URL with variables cannot be resolved without guessing
		return ""
	}
	return s.Servers[0].URL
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
	candidates := []any{p.Example, p.XExample, p.Default, first(p.Enum)}
	if p.Schema != nil {
		candidates = append(candidates, p.Schema.Example, p.Schema.Default, first(p.Schema.Enum))
	}
	for _, candidate := range candidates {
		if candidate == nil {
			continue
		}
		switch candidate.(type) {
		case map[string]any, []any:
			continue
		}
		if value := fmt.Sprint(candidate); value != "" {
			return value, true
		}
	}
	return "", false
}

func first(values []any) any {
	if len(values) == 0 {
		return nil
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
