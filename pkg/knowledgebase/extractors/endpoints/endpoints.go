// Package endpoints is a knowledgebase.Extractor that classifies a crawled
// request as an API endpoint (REST, GraphQL, SOAP, AJAX/XHR) by inspecting
// method, URL, headers, and content types. Emits per-response, one entry
// per qualifying request.
//
// Output schema (all values strings unless noted):
//
//	class        : "rest" | "graphql" | "soap" | "xhr"
//	method       : uppercase HTTP verb
//	url          : request URL with userinfo and fragment stripped
//	content_type : lowercased media type without parameters (optional)
//	auth         : lowercased auth scheme, e.g. "bearer" / "basic" (optional)
//	params       : []string of query parameter names in first-seen order (optional)
//
// The extractor is read-only with respect to its inputs: it MUST NOT mutate
// req or resp (headers, body, URL).
package endpoints

import (
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

const Name = "endpoints"

type Extractor struct{}

func New() *Extractor { return &Extractor{} }

func (e *Extractor) Name() string { return Name }

func (e *Extractor) Extract(_ string, req *http.Request, resp *http.Response) map[string]any {
	if req == nil {
		return nil
	}

	method := strings.ToUpper(req.Method)
	urlStr := safeURLString(req.URL)
	pathLower := ""
	if req.URL != nil {
		pathLower = strings.ToLower(req.URL.Path)
	}
	reqCT := req.Header.Get("Content-Type")
	respCT := ""
	if resp != nil {
		respCT = resp.Header.Get("Content-Type")
	}
	soapAction := req.Header.Get("SOAPAction")

	class := classify(method, pathLower, reqCT, respCT, soapAction)
	if class == "" {
		return nil
	}

	out := map[string]any{
		"class":  class,
		"method": method,
		"url":    urlStr,
	}
	if ct := primaryContentType(respCT, reqCT); ct != "" {
		out["content_type"] = ct
	}
	if scheme := authScheme(req.Header.Get("Authorization")); scheme != "" {
		out["auth"] = scheme
	}
	if req.URL != nil {
		if params := paramNames(req.URL.RawQuery); len(params) > 0 {
			out["params"] = params
		}
	}
	return out
}

// classify decides which endpoint family a request belongs to. Decision tree
// (first match wins):
//
//  1. SOAPAction header or soap+xml content-type on either side -> "soap"
//  2. "graphql" path component or application/graphql content-type -> "graphql"
//  3. JSON/XML body and (mutating verb OR API-looking path)       -> "rest"
//  4. JSON GET to a non-API path                                  -> "xhr"
//  5. form-urlencoded or multipart on a mutating verb             -> "rest"
//  6. otherwise                                                   -> "" (skip)
//
// pathLower is the lowercased URL path (no scheme/host/query) so that
// substring/segment checks aren't fooled by hostnames or query params.
func classify(method, pathLower, reqCT, respCT, soapAction string) string {
	if soapAction != "" || hasMediaTypeSuffix(reqCT, "soap+xml") || hasMediaTypeSuffix(respCT, "soap+xml") {
		return "soap"
	}
	if hasPathSegment(pathLower, "graphql") ||
		containsAny(reqCT, "application/graphql") ||
		containsAny(respCT, "application/graphql") {
		return "graphql"
	}

	isJSON := isJSONMediaType(reqCT) || isJSONMediaType(respCT)
	isXML := isXMLMediaType(reqCT) || isXMLMediaType(respCT)
	isForm := mediaTypeOf(reqCT) == "application/x-www-form-urlencoded" || mediaTypeOf(reqCT) == "multipart/form-data"

	apiPath := matchesAPIPath(pathLower)
	mutating := isMutatingVerb(method)

	if (isJSON || isXML) && (mutating || apiPath) {
		return "rest"
	}
	if isJSON && method == "GET" {
		return "xhr"
	}
	if isForm && mutating {
		return "rest"
	}
	return ""
}

// apiPathSegments are the path segments whose presence suggests an API
// endpoint. A segment is compared whole, so "/api" and "/api/" are the same
// endpoint and a word that merely starts with "api" is not one. Kept
// intentionally generous; the classifier still requires a structured
// content-type or a mutating verb to return "rest".
var apiPathSegments = []string{
	"api", "v1", "v2", "v3", "rest", "rpc", "oauth",
}

// apiPathSegmentPrefixes are the starts of a segment that mark an API path,
// such as "jsonrpc" in "jsonrpc.php" or ".well-known" in
// ".well-known/openid-configuration".
var apiPathSegmentPrefixes = []string{
	"jsonrpc", ".well-known", "openapi",
}

func matchesAPIPath(pathLower string) bool {
	for _, seg := range strings.Split(pathLower, "/") {
		if seg == "" {
			continue
		}
		for _, name := range apiPathSegments {
			if seg == name {
				return true
			}
		}
		for _, prefix := range apiPathSegmentPrefixes {
			if strings.HasPrefix(seg, prefix) {
				return true
			}
		}
	}
	return false
}

// hasPathSegment reports whether name appears as a full "/"-separated segment
// of pathLower (e.g. "/graphql", "/api/graphql", but not "/notgraphql/blob").
func hasPathSegment(pathLower, name string) bool {
	for _, seg := range strings.Split(pathLower, "/") {
		if seg == name {
			return true
		}
	}
	return false
}

func isMutatingVerb(method string) bool {
	switch method {
	case "POST", "PUT", "PATCH", "DELETE":
		return true
	}
	return false
}

func containsAny(haystack, needle string) bool {
	if haystack == "" {
		return false
	}
	return strings.Contains(strings.ToLower(haystack), needle)
}

// isJSONMediaType reports whether a content type is JSON. The structured
// suffixes count: application/problem+json and application/vnd.api+json are
// JSON documents whose media type names their format.
func isJSONMediaType(contentType string) bool {
	return mediaTypeOf(contentType) == "application/json" || hasMediaTypeSuffix(contentType, "+json")
}

// isXMLMediaType reports whether a content type is XML, with the same rule for
// the structured suffixes as isJSONMediaType. An image such as image/svg+xml
// is not an API document, so its suffix does not count.
func isXMLMediaType(contentType string) bool {
	mediaType := mediaTypeOf(contentType)
	if strings.HasPrefix(mediaType, "image/") {
		return false
	}
	return mediaType == "application/xml" || mediaType == "text/xml" || strings.HasSuffix(mediaType, "+xml")
}

// mediaTypeOf returns the media type of a Content-Type header without its
// parameters, so a parameter that happens to name another type is not read as
// that type.
func mediaTypeOf(contentType string) string {
	if contentType == "" {
		return ""
	}
	mediaType, _, _ := strings.Cut(contentType, ";")
	return strings.ToLower(strings.TrimSpace(mediaType))
}

// hasMediaTypeSuffix reports whether the media type of a Content-Type header
// ends with suffix.
func hasMediaTypeSuffix(contentType, suffix string) bool {
	return strings.HasSuffix(mediaTypeOf(contentType), suffix)
}

func primaryContentType(respCT, reqCT string) string {
	pick := respCT
	if pick == "" {
		pick = reqCT
	}
	return mediaTypeOf(pick)
}

// authScheme returns the lowercased scheme of an Authorization header (the
// token before the first space, e.g. "bearer" or "basic"). Returns "" when
// the header is empty or doesn't follow the "<scheme> <credentials>" shape,
// in which case the auth field is omitted from the output to avoid emitting
// noise for non-RFC headers.
func authScheme(authHeader string) string {
	authHeader = strings.TrimSpace(authHeader)
	if authHeader == "" {
		return ""
	}
	if i := strings.Index(authHeader, " "); i > 0 {
		return strings.ToLower(authHeader[:i])
	}
	return ""
}

// paramNames returns the deduplicated names of query parameters in first-seen
// order. A name is reported decoded, the way the client wrote it: "filter%5B"
// is the parameter "filter[", and the two spellings of a space, "+" and "%20",
// are one name. A name that does not decode is kept as it arrived. Dedup is
// intentionally case-sensitive: "Q" and "q" are kept as two names because most
// APIs treat parameter casing as significant.
func paramNames(rawQuery string) []string {
	if rawQuery == "" {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, kv := range strings.Split(rawQuery, "&") {
		if kv == "" {
			continue
		}
		name := kv
		if i := strings.Index(kv, "="); i >= 0 {
			name = kv[:i]
		}
		if name == "" {
			continue
		}
		// a name that decodes to bytes which are not UTF-8 keeps its escaped
		// spelling, since two such names would otherwise print the same
		if decoded, err := url.QueryUnescape(name); err == nil && utf8.ValidString(decoded) {
			name = decoded
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	return out
}

// safeURLString returns u as a string with userinfo and fragment stripped so
// credentials embedded in the URL never reach knowledgebase output.
func safeURLString(u *url.URL) string {
	if u == nil {
		return ""
	}
	clone := *u
	clone.User = nil
	clone.Fragment = ""
	clone.RawFragment = ""
	return clone.String()
}
