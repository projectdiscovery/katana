package output

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"golang.org/x/net/html"
)

// Functional endpoint tags assigned to crawl results so downstream scanners
// (such as nuclei) can route templates per endpoint capability.
const (
	TagAdmin             = "admin"
	TagAPI               = "api"
	TagDebug             = "debug"
	TagDownload          = "download"
	TagGraphQL           = "graphql"
	TagIDORCandidate     = "idor-candidate"
	TagLogin             = "login"
	TagOAuth             = "oauth"
	TagPasswordReset     = "password-reset"
	TagPayment           = "payment"
	TagRedirectCandidate = "redirect-candidate"
	TagRegister          = "register"
	TagSSRFCandidate     = "ssrf-candidate"
	TagUpload            = "upload"
	TagWebhook           = "webhook"
)

// AllEndpointTags lists every supported endpoint function tag in sorted order.
var AllEndpointTags = []string{
	TagAdmin,
	TagAPI,
	TagDebug,
	TagDownload,
	TagGraphQL,
	TagIDORCandidate,
	TagLogin,
	TagOAuth,
	TagPasswordReset,
	TagPayment,
	TagRedirectCandidate,
	TagRegister,
	TagSSRFCandidate,
	TagUpload,
	TagWebhook,
}

// ValidateEndpointTags trims, normalizes, and validates user-supplied tag
// filter values against AllEndpointTags. Empty entries are ignored.
func ValidateEndpointTags(tags []string) ([]string, error) {
	if len(tags) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(tags))
	for _, raw := range tags {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		matched := ""
		for _, valid := range AllEndpointTags {
			if strings.EqualFold(t, valid) {
				matched = valid
				break
			}
		}
		if matched == "" {
			return nil, fmt.Errorf("unknown endpoint tag %q (valid tags: %s)", t, strings.Join(AllEndpointTags, ", "))
		}
		out = append(out, matched)
	}
	return out, nil
}

// maxHTMLTagScanBytes bounds fallback HTML tokenization when Response.Reader
// is nil so multi-megabyte responses cannot stall output writing.
const maxHTMLTagScanBytes = 256 * 1024

// ClassifyEndpointTags inspects a crawl result's request and response (without
// mutating either) and returns a sorted, deduplicated slice of functional tags.
// Returns nil when no functional tags apply.
func ClassifyEndpointTags(result *Result) []string {
	if result == nil || result.Request == nil || result.Request.URL == "" {
		return nil
	}

	parsed, err := url.Parse(result.Request.URL)
	if err != nil {
		return nil
	}

	tags := make(map[string]struct{})
	add := func(tag string) {
		tags[tag] = struct{}{}
	}

	method := strings.ToUpper(strings.TrimSpace(result.Request.Method))
	rawSegments := splitPathSegments(parsed.Path)
	normSegments := normalizeSegments(rawSegments)
	ext := cleanPathExt(rawSegments)
	query := parsed.Query()

	reqCT := effectiveRequestHeaderValue(result, "Content-Type")
	soapAction := effectiveRequestHeaderValue(result, "SOAPAction")
	var respCT, contentDisp string
	if result.Response != nil {
		respCT = responseHeaderValue(result.Response, "Content-Type")
		contentDisp = responseHeaderValue(result.Response, "Content-Disposition")
	}

	// Path-based functional classification (exact normalized segment matching
	// avoids substring false positives such as "/blog/how-to-build-a-login").
	classifyPathSegments(normSegments, ext, add)

	// Query-parameter-based functional and vulnerability-surface tags.
	classifyQueryParams(normSegments, query, add)

	// GraphQL detection across path, content-type, knowledgebase, and POST body.
	if isGraphQLEndpoint(normSegments, ext, method, reqCT, respCT, result.Request.Body, result.Response) {
		add(TagGraphQL)
	}

	// API detection across path namespace, structured content-types, and SOAP.
	if isAPIEndpoint(normSegments, ext, method, reqCT, respCT, soapAction, result.Response) {
		add(TagAPI)
	}

	// Upload detection via multipart request or multipart forms / file inputs.
	if containsLower(reqCT, "multipart/form-data") {
		add(TagUpload)
	}

	// Download detection via Content-Disposition: attachment.
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentDisp)), "attachment") {
		add(TagDownload)
	}

	// IDOR candidate detection via path object identifiers or ID query params.
	if !isStaticAssetExt(ext) && (hasIDORPathSegment(rawSegments, normSegments) || hasIDORQueryParam(query)) {
		add(TagIDORCandidate)
	}

	// Response form and HTML input signals (login, register, password-reset, upload).
	// Derive the self-posting login-suppression flag from the final document URL
	// (not the mutable tags map) so redirects and form order cannot corrupt it.
	if result.Response != nil {
		docURL := documentURLForResult(parsed, result.Response)
		pageSkipSelfPostLogin := pageIsRegisterOrResetPath(docURL)
		classifyResponseForms(result.Response, docURL, pageSkipSelfPostLogin, add)
	}

	if len(tags) == 0 {
		return nil
	}
	out := make([]string, 0, len(tags))
	for tag := range tags {
		out = append(out, tag)
	}
	slices.Sort(out)
	return out
}

func splitPathSegments(rawPath string) []string {
	parts := strings.Split(rawPath, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if idx := strings.IndexByte(p, ';'); idx >= 0 {
			p = p[:idx]
		}
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cleanPathExt(rawSegments []string) string {
	if len(rawSegments) == 0 {
		return ""
	}
	return strings.ToLower(path.Ext(rawSegments[len(rawSegments)-1]))
}

func normalizeSegments(raw []string) []string {
	out := make([]string, len(raw))
	for i, seg := range raw {
		lower := strings.ToLower(seg)
		out[i] = stripServerExt(lower)
	}
	return out
}

// stripServerExt strips common dynamic script/page extensions from a path
// segment so "/login.php" or "/upload.aspx" normalizes to "login" / "upload".
func stripServerExt(seg string) string {
	for _, ext := range []string{".php", ".asp", ".aspx", ".jsp", ".jspx", ".html", ".htm", ".do", ".action", ".cgi", ".pl"} {
		if strings.HasSuffix(seg, ext) && len(seg) > len(ext) {
			return seg[:len(seg)-len(ext)]
		}
	}
	return seg
}

var (
	loginSegments = map[string]struct{}{
		"login": {}, "signin": {}, "sign-in": {}, "sign_in": {},
		"log-in": {}, "log_in": {}, "authenticate": {},
	}
	registerSegments = map[string]struct{}{
		"register": {}, "signup": {}, "sign-up": {}, "sign_up": {},
		"registration": {}, "create-account": {}, "create_account": {},
		"new-account": {}, "new_account": {},
	}
	passwordResetSegments = map[string]struct{}{
		"forgot-password": {}, "forgot_password": {}, "forgotpassword": {},
		"reset-password": {}, "reset_password": {}, "resetpassword": {},
		"password-reset": {}, "password_reset": {}, "passwordreset": {},
		"password-recovery": {}, "password_recovery": {},
		"recover-password": {}, "recover_password": {},
		"lost-password": {}, "lost_password": {}, "lostpassword": {},
		"change-password": {}, "change_password": {}, "changepassword": {},
	}
	oauthSegments = map[string]struct{}{
		"oauth": {}, "oauth2": {}, "oidc": {}, "openid": {},
		"sso": {}, "saml": {}, "saml2": {},
		"openid-configuration": {}, "oauth-authorization-server": {},
		"oauth-protected-resource": {},
	}
	uploadSegments = map[string]struct{}{
		"upload": {}, "uploads": {}, "file-upload": {}, "file_upload": {},
		"fileupload": {}, "upload-file": {}, "upload_file": {},
		"import-file": {}, "import_file": {},
	}
	downloadSegments = map[string]struct{}{
		"download": {}, "downloads": {}, "export": {}, "exports": {},
		"attachment": {}, "attachments": {},
	}
	adminSegments = map[string]struct{}{
		"admin": {}, "administrator": {}, "administration": {},
		"wp-admin": {}, "admin-panel": {}, "admin_panel": {}, "adminpanel": {},
		"backoffice": {}, "back-office": {}, "back_office": {},
		"webadmin": {}, "sysadmin": {}, "cpanel": {}, "superuser": {},
		"phpmyadmin": {}, "adminer": {}, "manager": {},
	}
	paymentSegments = map[string]struct{}{
		"checkout": {}, "payment": {}, "payments": {}, "billing": {},
		"pay": {}, "invoice": {}, "invoices": {}, "subscribe": {},
		"subscription": {}, "subscriptions": {}, "charge": {}, "refund": {},
	}
	webhookSegments = map[string]struct{}{
		"webhook": {}, "webhooks": {},
	}
	debugSegments = map[string]struct{}{
		"debug": {}, "actuator": {}, "pprof": {}, "phpinfo": {},
		"swagger": {}, "swagger-ui": {}, "swagger.json": {}, "swagger.yaml": {}, "swagger.yml": {},
		"api-docs": {}, "graphiql": {},
		"heapdump": {}, "threaddump": {}, "_profiler": {}, "elmah": {},
		"metrics": {}, "healthz": {}, "readyz": {},
	}
	graphqlSegments = map[string]struct{}{
		"graphql": {}, "graphiql": {}, "gql": {},
	}
	apiNamespaceSegments = map[string]struct{}{
		"api": {}, "rest": {}, "v1": {}, "v2": {}, "v3": {}, "v4": {},
		"rpc": {}, "jsonrpc": {}, "openapi": {}, "openapi.json": {}, "openapi.yaml": {}, "openapi.yml": {},
		"swagger": {}, "swagger.json": {}, "swagger.yaml": {}, "swagger.yml": {},
		"api-docs": {}, "soap": {},
	}
)

func classifyPathSegments(segments []string, ext string, add func(string)) {
	if isStaticAssetExt(ext) {
		for _, seg := range segments {
			if _, ok := downloadSegments[seg]; ok {
				add(TagDownload)
			}
		}
		return
	}
	for i, seg := range segments {
		if _, ok := loginSegments[seg]; ok {
			add(TagLogin)
		}
		if _, ok := registerSegments[seg]; ok {
			add(TagRegister)
		}
		if _, ok := passwordResetSegments[seg]; ok {
			add(TagPasswordReset)
		}
		if _, ok := oauthSegments[seg]; ok {
			add(TagOAuth)
		}
		if _, ok := uploadSegments[seg]; ok {
			add(TagUpload)
		}
		if _, ok := downloadSegments[seg]; ok {
			add(TagDownload)
		}
		if _, ok := adminSegments[seg]; ok {
			add(TagAdmin)
		}
		if _, ok := paymentSegments[seg]; ok {
			add(TagPayment)
		}
		if _, ok := webhookSegments[seg]; ok {
			add(TagWebhook)
		}
		if _, ok := debugSegments[seg]; ok {
			add(TagDebug)
		}

		// Two-segment password-reset paths such as /password/reset or /forgot/password.
		if i+1 < len(segments) {
			next := segments[i+1]
			if seg == "password" && (next == "reset" || next == "forgot" || next == "recover" || next == "change") {
				add(TagPasswordReset)
			}
			if (seg == "forgot" || seg == "reset" || seg == "recover") && next == "password" {
				add(TagPasswordReset)
			}
			if seg == "session" && next == "new" {
				add(TagLogin)
			}
		}
	}
}

var (
	// Explicit redirect query parameters (stored lowercased without '_' or '-')
	// that almost always denote a redirect target regardless of whether the
	// current sample value is a full URL.
	strongRedirectParams = map[string]struct{}{
		"redirect": {}, "redirecturi": {}, "redirecturl": {}, "redirectto": {},
		"returnurl": {}, "returnuri": {}, "returnto": {},
		"nexturl": {}, "goto": {}, "redir": {},
		"callbackurl": {}, "successurl": {}, "cancelurl": {}, "continueurl": {},
	}
	// Ambiguous parameters (e.g. ?next=2 for pagination, ?target=blank) that
	// count as redirect candidates only when the value looks like a URL or path.
	weakRedirectParams = map[string]struct{}{
		"next": {}, "return": {}, "continue": {}, "dest": {},
		"destination": {}, "forward": {}, "target": {}, "out": {},
	}
	// Explicit server-side fetch / remote URL parameters (stored lowercased
	// without '_' or '-' so snake_case, kebab-case, and camelCase all match).
	strongSSRFParams = map[string]struct{}{
		"webhookurl": {}, "proxyurl": {}, "fetchurl": {}, "importurl": {},
		"previewurl": {}, "downloadurl": {}, "pdfurl": {}, "imageurl": {},
		"imgurl": {}, "avatarurl": {}, "feedurl": {}, "sourceurl": {},
		"endpointurl": {}, "remoteurl": {}, "fileurl": {},
	}
	// Generic URL/host parameters that count as SSRF candidates only when
	// paired with a URL-like value.
	weakSSRFParams = map[string]struct{}{
		"url": {}, "uri": {}, "webhook": {}, "callback": {}, "endpoint": {},
		"proxy": {}, "fetch": {}, "feed": {}, "src": {}, "host": {},
		"domain": {}, "site": {}, "link": {},
	}
)

func normalizeParamKey(k string) string {
	lower := strings.ToLower(k)
	if !strings.ContainsAny(lower, "_-") {
		return lower
	}
	var b strings.Builder
	b.Grow(len(lower))
	for i := 0; i < len(lower); i++ {
		if lower[i] != '_' && lower[i] != '-' {
			b.WriteByte(lower[i])
		}
	}
	return b.String()
}

func classifyQueryParams(segments []string, query url.Values, add func(string)) {
	if len(query) == 0 {
		return
	}

	var hasClientID, hasOAuthFlowParam bool
	for k, vals := range query {
		kl := strings.ToLower(k)
		kn := normalizeParamKey(k)
		if kl == "client_id" {
			hasClientID = true
		}
		if kl == "redirect_uri" || kl == "response_type" || kl == "code_challenge" || kl == "grant_type" {
			hasOAuthFlowParam = true
		}
		if kl == "samlrequest" || kl == "samlresponse" {
			add(TagOAuth)
		}

		if _, ok := strongRedirectParams[kn]; ok {
			add(TagRedirectCandidate)
		} else if _, ok := weakRedirectParams[kl]; ok && anyValueLooksLikeRedirect(vals) {
			add(TagRedirectCandidate)
		}

		if _, ok := strongSSRFParams[kn]; ok {
			add(TagSSRFCandidate)
		} else if _, ok := weakSSRFParams[kl]; ok && anyValueLooksLikeRemoteURL(vals) {
			add(TagSSRFCandidate)
		}
	}

	if hasClientID && hasOAuthFlowParam {
		add(TagOAuth)
	} else if slices.Contains(segments, "authorize") && hasClientID {
		add(TagOAuth)
	}
}

func anyValueLooksLikeRedirect(vals []string) bool {
	for _, v := range vals {
		t := strings.ToLower(strings.TrimSpace(v))
		if strings.HasPrefix(t, "/") || strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
			return true
		}
	}
	return false
}

func anyValueLooksLikeRemoteURL(vals []string) bool {
	for _, v := range vals {
		t := strings.ToLower(strings.TrimSpace(v))
		if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") ||
			strings.HasPrefix(t, "ftp://") || strings.HasPrefix(t, "//") {
			return true
		}
	}
	return false
}

func isGraphQLEndpoint(segments []string, ext, method, reqCT, respCT, reqBody string, resp *navigation.Response) bool {
	if containsLower(reqCT, "application/graphql") || containsLower(respCT, "application/graphql") {
		return true
	}
	if method == http.MethodPost && isGraphQLJSONBody(reqBody) {
		return true
	}
	if !isStaticAssetExt(ext) {
		for _, seg := range segments {
			if _, ok := graphqlSegments[seg]; ok {
				return true
			}
		}
		if resp != nil && resp.KnowledgeBase != nil {
			if ep, ok := resp.KnowledgeBase["endpoints"].(map[string]any); ok {
				if class, ok := ep["class"].(string); ok && strings.EqualFold(class, "graphql") {
					return true
				}
			}
		}
	}
	return false
}

func isGraphQLJSONBody(body string) bool {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") || !strings.Contains(trimmed, `"query"`) {
		return false
	}
	var payload struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
		return false
	}
	q := strings.TrimSpace(payload.Query)
	if q == "" {
		return false
	}
	// Real GraphQL operations always carry a selection set delimited by { ... }.
	// Requiring matching braces avoids misclassifying ordinary JSON search
	// payloads such as {"query": "query performance"} or {"query": "mutation testing"}.
	openBrace := strings.IndexByte(q, '{')
	closeBrace := strings.LastIndexByte(q, '}')
	if openBrace < 0 || closeBrace <= openBrace {
		return false
	}
	ql := strings.ToLower(q)
	if strings.HasPrefix(ql, "{") || strings.Contains(ql, "__schema") || strings.Contains(ql, "__type") {
		return true
	}
	for _, kw := range []string{"query", "mutation", "subscription", "fragment"} {
		if strings.HasPrefix(ql, kw) && len(ql) > len(kw) {
			if !isGraphQLNameChar(ql[len(kw)]) {
				return true
			}
		}
	}
	return false
}

func isGraphQLNameChar(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isAPIEndpoint(segments []string, ext, method, reqCT, respCT, soapAction string, resp *navigation.Response) bool {
	if soapAction != "" || ext == ".asmx" || ext == ".svc" || ext == ".wsdl" {
		return true
	}
	if containsLower(reqCT, "soap+xml") || containsLower(respCT, "soap+xml") ||
		containsLower(reqCT, "application/graphql") || containsLower(respCT, "application/graphql") {
		return true
	}
	if !isStaticAssetExt(ext) {
		for _, seg := range segments {
			if _, ok := apiNamespaceSegments[seg]; ok {
				return true
			}
		}
		if resp != nil && resp.KnowledgeBase != nil {
			if ep, ok := resp.KnowledgeBase["endpoints"].(map[string]any); ok {
				if class, ok := ep["class"].(string); ok &&
					(strings.EqualFold(class, "graphql") || strings.EqualFold(class, "soap")) {
					return true
				}
			}
		}
	}
	// Ignore static GET .json and .xml files (such as /manifest.json or
	// /sitemap.xml) when the path has no API namespace segment or explicit
	// GraphQL/SOAP classification.
	if (method == "" || method == http.MethodGet) && (ext == ".json" || ext == ".xml") {
		return false
	}
	if isStaticAssetExt(ext) {
		return false
	}
	isStructured := func(ct string) bool {
		return containsLower(ct, "application/json") ||
			containsLower(ct, "+json") ||
			containsLower(ct, "application/xml")
	}
	return isStructured(reqCT) || isStructured(respCT)
}

var staticAssetExts = map[string]struct{}{
	".js": {}, ".mjs": {}, ".cjs": {}, ".css": {}, ".map": {},
	".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".svg": {},
	".ico": {}, ".webp": {}, ".avif": {}, ".bmp": {},
	".woff": {}, ".woff2": {}, ".ttf": {}, ".eot": {}, ".otf": {},
	".mp3": {}, ".mp4": {}, ".webm": {}, ".ogg": {}, ".wav": {},
}

func isStaticAssetExt(ext string) bool {
	_, ok := staticAssetExts[ext]
	return ok
}

// nonResourcePredecessors are path segments whose following numeric/UUID token
// is usually a version, date, page number, or static bucket rather than an
// object identifier vulnerable to IDOR.
var nonResourcePredecessors = map[string]struct{}{
	"v1": {}, "v2": {}, "v3": {}, "v4": {}, "api": {},
	"page": {}, "pages": {}, "p": {},
	"static": {}, "assets": {}, "dist": {}, "build": {}, "chunks": {},
	"images": {}, "img": {}, "fonts": {}, "css": {}, "js": {}, "media": {},
	"blog": {}, "news": {}, "archive": {}, "archives": {}, "date": {},
	"calendar": {}, "year": {}, "month": {}, "day": {},
}

func hasIDORPathSegment(rawSegments, normSegments []string) bool {
	if len(rawSegments) < 2 {
		return false
	}
	candidates := rawSegments
	if last := rawSegments[len(rawSegments)-1]; last != "" {
		if stripped := stripTrailingFileExt(last); stripped != last {
			candidates = append(append([]string(nil), rawSegments[:len(rawSegments)-1]...), stripped)
		}
	}
	for i := 1; i < len(candidates); i++ {
		seg := candidates[i]
		if !looksLikeObjectID(seg) {
			continue
		}
		prev := normSegments[i-1]
		if _, skip := nonResourcePredecessors[prev]; skip {
			continue
		}
		// Skip date paths like /2026/12/25 or /posts/2026/12.
		if isLikelyDateSegment(candidates, i) {
			continue
		}
		// Predecessor must look like a resource name (letters, not another ID).
		if !looksLikeResourceName(prev) {
			continue
		}
		return true
	}
	return false
}

// stripTrailingFileExt removes a trailing alphabetic-leading file extension
// (such as .json, .xml, .pdf, .php) from a path segment so object IDs like
// 42.json or 1001.pdf are recognized without turning version numbers like 1.2
// into numeric IDs.
func stripTrailingFileExt(seg string) string {
	dot := strings.LastIndexByte(seg, '.')
	if dot <= 0 || dot >= len(seg)-1 {
		return seg
	}
	ext := seg[dot+1:]
	if len(ext) > 10 {
		return seg
	}
	first := ext[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z')) {
		return seg
	}
	if !isAlphaNum(ext) {
		return seg
	}
	return seg[:dot]
}

func looksLikeResourceName(seg string) bool {
	if seg == "" || looksLikeObjectID(seg) {
		return false
	}
	hasLetter := false
	for _, r := range seg {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			hasLetter = true
			break
		}
	}
	return hasLetter
}

func isLikelyDateSegment(rawSegments []string, idx int) bool {
	seg := rawSegments[idx]
	if isYear(seg) {
		if idx+1 < len(rawSegments) && isTwoDigitRange(rawSegments[idx+1], 1, 12) {
			return true
		}
	}
	if isTwoDigitRange(seg, 1, 12) && idx > 0 && isYear(rawSegments[idx-1]) {
		return true
	}
	if isTwoDigitRange(seg, 1, 31) && idx >= 2 && isYear(rawSegments[idx-2]) && isTwoDigitRange(rawSegments[idx-1], 1, 12) {
		return true
	}
	return false
}

func isYear(s string) bool {
	if len(s) != 4 || !isAllDigits(s) {
		return false
	}
	y, err := strconv.Atoi(s)
	return err == nil && y >= 1900 && y <= 2100
}

func isTwoDigitRange(s string, minVal, maxVal int) bool {
	if len(s) < 1 || len(s) > 2 || !isAllDigits(s) {
		return false
	}
	v, err := strconv.Atoi(s)
	return err == nil && v >= minVal && v <= maxVal
}

func looksLikeObjectID(seg string) bool {
	if seg == "" {
		return false
	}
	// Pure numeric ID (1..20 digits, covering int64/uint64 and 19-digit snowflakes).
	if len(seg) <= 20 && isAllDigits(seg) {
		return true
	}
	// UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx).
	if isUUID(seg) {
		return true
	}
	// 24-hex MongoDB ObjectId.
	if len(seg) == 24 && isAllHex(seg) {
		return true
	}
	// Prefixed resource IDs like usr_12345, ord_abc123def, acct_9f8a7b6c.
	// Require at least one digit in the suffix so ordinary snake_case words
	// like user_settings or user_accounts are not mistaken for object IDs.
	if idx := strings.IndexByte(seg, '_'); idx >= 2 && idx <= 6 && len(seg)-idx-1 >= 4 {
		prefix := strings.ToLower(seg[:idx])
		suffix := seg[idx+1:]
		if _, ok := idPrefixes[prefix]; ok && isAlphaNum(suffix) && hasDigit(suffix) {
			return true
		}
	}
	return false
}

func hasDigit(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			return true
		}
	}
	return false
}

var idPrefixes = map[string]struct{}{
	"usr": {}, "user": {}, "acct": {}, "acc": {}, "org": {}, "ord": {},
	"inv": {}, "doc": {}, "file": {}, "proj": {}, "tkt": {}, "msg": {},
	"cust": {}, "cus": {}, "sub": {}, "pay": {}, "ch": {}, "pi": {},
	"item": {}, "rec": {}, "rep": {}, "mem": {},
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isAllHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isAlphaNum(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	if s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	return isAllHex(s[0:8]) && isAllHex(s[9:13]) && isAllHex(s[14:18]) && isAllHex(s[19:23]) && isAllHex(s[24:36])
}

var (
	idorQueryParams = map[string]struct{}{
		"id": {}, "uid": {}, "uuid": {}, "guid": {},
		"userid": {}, "accountid": {}, "profileid": {}, "orderid": {},
		"invoiceid": {}, "docid": {}, "documentid": {}, "fileid": {},
		"recordid": {}, "itemid": {}, "orgid": {}, "tenantid": {},
		"memberid": {}, "customerid": {}, "projectid": {}, "ticketid": {},
		"messageid": {}, "reportid": {}, "objectid": {},
	}
	// Non-IDOR *_id parameters (analytics, OAuth client, UI state, tracing).
	nonIDORIDParams = map[string]struct{}{
		"client_id": {}, "session_id": {}, "csrf_id": {}, "ga_id": {},
		"utm_id": {}, "trace_id": {}, "request_id": {}, "correlation_id": {},
		"page_id": {}, "tab_id": {}, "step_id": {}, "widget_id": {},
		"theme_id": {}, "lang_id": {}, "locale_id": {}, "app_id": {},
		"tracking_id": {}, "measurement_id": {},
	}
)

func hasIDORQueryParam(query url.Values) bool {
	for k, vals := range query {
		if !hasNonEmptyValue(vals) {
			continue
		}
		kl := strings.ToLower(k)
		if _, skip := nonIDORIDParams[kl]; skip {
			continue
		}
		if _, ok := idorQueryParams[kl]; ok {
			return true
		}
		if strings.HasSuffix(kl, "_id") && len(kl) > 3 {
			return true
		}
		// camelCase object ID parameters like userId, orderId, documentId,
		// and uppercase-suffix forms like productID (preceded by a lowercase letter).
		if len(k) > 2 && (strings.HasSuffix(k, "Id") || (strings.HasSuffix(k, "ID") && k[len(k)-3] >= 'a' && k[len(k)-3] <= 'z')) {
			snake := strings.ToLower(k[:len(k)-2]) + "_id"
			if _, skip := nonIDORIDParams[snake]; !skip {
				return true
			}
		}
	}
	return false
}

func hasNonEmptyValue(vals []string) bool {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func documentURLForResult(reqURL *url.URL, resp *navigation.Response) *url.URL {
	if resp != nil {
		if resp.Reader != nil && resp.Reader.Url != nil {
			return resp.Reader.Url
		}
		if resp.Resp != nil && resp.Resp.Request != nil && resp.Resp.Request.URL != nil {
			return resp.Resp.Request.URL
		}
	}
	return reqURL
}

// pageIsRegisterOrResetPath reports whether the final document path is a
// register or password-reset page.
func pageIsRegisterOrResetPath(u *url.URL) bool {
	if u == nil {
		return false
	}
	var isRegOrReset bool
	rawSegs := splitPathSegments(u.Path)
	ext := cleanPathExt(rawSegs)
	classifyPathSegments(normalizeSegments(rawSegs), ext, func(tag string) {
		if tag == TagRegister || tag == TagPasswordReset {
			isRegOrReset = true
		}
	})
	return isRegOrReset
}

func resolveDocumentBaseURL(resp *navigation.Response, docURL *url.URL) *url.URL {
	if docURL == nil || resp == nil {
		return docURL
	}
	var baseHref string
	if resp.Reader != nil {
		resp.Reader.Find("base[href]").EachWithBreak(func(_ int, s *goquery.Selection) bool {
			if s.Get(0).Namespace != "" || s.ParentsFiltered("template").Length() > 0 {
				return true
			}
			if href, exists := s.Attr("href"); exists {
				baseHref = strings.TrimSpace(href)
				return false
			}
			return true
		})
	} else if resp.Body != "" {
		body := resp.Body
		if len(body) > maxHTMLTagScanBytes {
			body = body[:maxHTMLTagScanBytes]
		}
		if strings.Contains(strings.ToLower(body), "<base") {
			baseHref = extractFirstBaseHref(body)
		}
	}
	if baseHref == "" {
		return docURL
	}
	resolved, err := docURL.Parse(baseHref)
	if err != nil || resolved.Hostname() == "" ||
		(!strings.EqualFold(resolved.Scheme, "http") && !strings.EqualFold(resolved.Scheme, "https")) {
		return docURL
	}
	return resolved
}

func extractFirstBaseHref(body string) string {
	z := html.NewTokenizer(strings.NewReader(body))
	templateDepth := 0
	foreignDepth := 0
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return ""
		case html.StartTagToken:
			tn, hasAttr := z.TagName()
			tag := strings.ToLower(string(tn))
			switch tag {
			case "template":
				templateDepth++
			case "svg", "math":
				foreignDepth++
			case "base":
				if templateDepth > 0 || foreignDepth > 0 || !hasAttr {
					continue
				}
				for {
					k, v, more := z.TagAttr()
					if strings.EqualFold(string(k), "href") {
						return strings.TrimSpace(string(v))
					}
					if !more {
						break
					}
				}
			}
		case html.SelfClosingTagToken:
			tn, hasAttr := z.TagName()
			if templateDepth > 0 || foreignDepth > 0 || !hasAttr || !strings.EqualFold(string(tn), "base") {
				continue
			}
			for {
				k, v, more := z.TagAttr()
				if strings.EqualFold(string(k), "href") {
					return strings.TrimSpace(string(v))
				}
				if !more {
					break
				}
			}
		case html.EndTagToken:
			tn, _ := z.TagName()
			tag := strings.ToLower(string(tn))
			switch tag {
			case "template":
				if templateDepth > 0 {
					templateDepth--
				}
			case "svg", "math":
				if foreignDepth > 0 {
					foreignDepth--
				}
			}
		}
	}
}

func classifyResponseForms(resp *navigation.Response, docURL *url.URL, pageSkipSelfPostLogin bool, add func(string)) {
	// Skip non-HTML responses (e.g. JavaScript, JSON, plain text) before both
	// Reader and Body scanning so HTML embedded inside script strings is never
	// mistaken for real page forms.
	ct := responseHeaderValue(resp, "Content-Type")
	if ct != "" && !containsLower(ct, "html") && !containsLower(ct, "xhtml") {
		return
	}

	baseURL := resolveDocumentBaseURL(resp, docURL)

	for _, form := range resp.Forms {
		if containsLower(form.Enctype, "multipart/form-data") {
			add(TagUpload)
		}
		classifyFormAction(form.Action, baseURL, add)
	}

	if resp.Reader != nil {
		classifyDocumentForms(resp.Reader, docURL, baseURL, pageSkipSelfPostLogin, add)
		return
	}

	// Fallback: tokenize HTML body when Reader is unavailable (e.g. headless/hybrid
	// or synthetic responses) without mutating Response.
	if resp.Body == "" {
		return
	}
	body := resp.Body
	if len(body) > maxHTMLTagScanBytes {
		body = body[:maxHTMLTagScanBytes]
	}
	lower := strings.ToLower(body)
	if !strings.Contains(lower, "<form") && !strings.Contains(lower, "<input") {
		return
	}
	classifyHTMLTokens(body, docURL, baseURL, pageSkipSelfPostLogin, add)
}

func isSelfPostingAction(action string, docURL, baseURL *url.URL) bool {
	trimmed := strings.TrimSpace(action)
	if trimmed == "" {
		return true
	}
	if docURL == nil {
		return strings.HasPrefix(trimmed, "#")
	}
	resolveAgainst := baseURL
	if resolveAgainst == nil {
		resolveAgainst = docURL
	}
	resolved, err := resolveAgainst.Parse(trimmed)
	if err != nil {
		return false
	}
	return strings.EqualFold(resolved.Scheme, docURL.Scheme) &&
		strings.EqualFold(resolved.Host, docURL.Host) &&
		resolved.Path == docURL.Path &&
		resolved.RawQuery == docURL.RawQuery
}

func isLoginPasswordForm(pwCount int, action, actionKind string, docURL, baseURL *url.URL, pageSkipSelfPostLogin bool) bool {
	if pwCount != 1 {
		return false
	}
	if actionKind == TagRegister || actionKind == TagPasswordReset {
		return false
	}
	// A self-posting form on a register or password-reset page is not a login form.
	if pageSkipSelfPostLogin && isSelfPostingAction(action, docURL, baseURL) {
		return false
	}
	return true
}

func classifyDocumentForms(doc *goquery.Document, docURL, baseURL *url.URL, pageSkipSelfPostLogin bool, add func(string)) {
	doc.Find("input").Each(func(_ int, sel *goquery.Selection) {
		if typ, exists := sel.Attr("type"); exists && strings.EqualFold(strings.TrimSpace(typ), "file") {
			add(TagUpload)
		}
	})

	var tableFormPwCounts map[*html.Node]int
	doc.Find("form").Each(func(_ int, form *goquery.Selection) {
		if enctype, exists := form.Attr("enctype"); exists && containsLower(enctype, "multipart/form-data") {
			add(TagUpload)
		}
		action, _ := form.Attr("action")
		action = strings.TrimSpace(action)
		actionKind := classifyFormAction(action, baseURL, add)

		pwCount := 0
		if form.Children().Length() == 0 && isTableParent(form.Parent()) {
			// HTML5 parsers foster-parent inputs when a <form> is opened directly
			// inside <table>/<tr>, leaving the <form> element empty. Build a single
			// O(N) ownership map in document order so each password input outside
			// any <form> is credited only to its preceding empty table form.
			if tableFormPwCounts == nil {
				tableFormPwCounts = indexTableFormPasswordInputs(doc)
			}
			if formNode := form.Get(0); formNode != nil {
				pwCount = tableFormPwCounts[formNode]
			}
		} else {
			form.Find("input").Each(func(_ int, sel *goquery.Selection) {
				if typ, exists := sel.Attr("type"); exists && strings.EqualFold(strings.TrimSpace(typ), "password") {
					pwCount++
				}
			})
		}
		if isLoginPasswordForm(pwCount, action, actionKind, docURL, baseURL, pageSkipSelfPostLogin) {
			add(TagLogin)
		}
	})
}

func indexTableFormPasswordInputs(doc *goquery.Document) map[*html.Node]int {
	counts := make(map[*html.Node]int)
	if doc == nil || len(doc.Nodes) == 0 {
		return counts
	}
	activeOwner := make(map[*html.Node]*html.Node)
	var tableStack []*html.Node
	formDepth := 0

	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n == nil {
			return
		}
		pushedTable := false
		enteredForm := false
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			switch tag {
			case "table":
				tableStack = append(tableStack, n)
				pushedTable = true
			case "form":
				enteredForm = true
				formDepth++
				if len(tableStack) > 0 && !hasElementChild(n) && isTableTagNode(n.Parent) {
					activeOwner[tableStack[len(tableStack)-1]] = n
				}
			case "input":
				if formDepth == 0 && len(tableStack) > 0 && isPasswordInputNode(n) {
					if owner := activeOwner[tableStack[len(tableStack)-1]]; owner != nil {
						counts[owner]++
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
		if enteredForm {
			formDepth--
		}
		if pushedTable {
			tableStack = tableStack[:len(tableStack)-1]
		}
	}

	for _, root := range doc.Nodes {
		walk(root)
	}
	return counts
}

func hasElementChild(n *html.Node) bool {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if c.Type == html.ElementNode {
			return true
		}
	}
	return false
}

func isTableTagNode(n *html.Node) bool {
	if n == nil || n.Type != html.ElementNode {
		return false
	}
	switch strings.ToLower(n.Data) {
	case "table", "thead", "tbody", "tfoot", "tr":
		return true
	default:
		return false
	}
}

func isPasswordInputNode(n *html.Node) bool {
	for _, attr := range n.Attr {
		if strings.EqualFold(attr.Key, "type") && strings.EqualFold(strings.TrimSpace(attr.Val), "password") {
			return true
		}
	}
	return false
}

func isTableParent(parent *goquery.Selection) bool {
	if parent == nil || parent.Length() == 0 {
		return false
	}
	switch strings.ToLower(goquery.NodeName(parent)) {
	case "table", "thead", "tbody", "tfoot", "tr":
		return true
	default:
		return false
	}
}

func classifyHTMLTokens(body string, docURL, baseURL *url.URL, pageSkipSelfPostLogin bool, add func(string)) {
	z := html.NewTokenizer(strings.NewReader(body))
	inForm := false
	formAction := ""
	formActionKind := ""
	formPwCount := 0
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			if inForm && isLoginPasswordForm(formPwCount, formAction, formActionKind, docURL, baseURL, pageSkipSelfPostLogin) {
				add(TagLogin)
			}
			return
		case html.StartTagToken, html.SelfClosingTagToken:
			tn, hasAttr := z.TagName()
			tag := strings.ToLower(string(tn))
			switch tag {
			case "form":
				if inForm && isLoginPasswordForm(formPwCount, formAction, formActionKind, docURL, baseURL, pageSkipSelfPostLogin) {
					add(TagLogin)
				}
				inForm = true
				formAction = ""
				formActionKind = ""
				formPwCount = 0
				if hasAttr {
					for {
						k, v, more := z.TagAttr()
						attr := strings.ToLower(string(k))
						val := string(v)
						if attr == "enctype" && containsLower(val, "multipart/form-data") {
							add(TagUpload)
						} else if attr == "action" {
							formAction = strings.TrimSpace(val)
							formActionKind = classifyFormAction(formAction, baseURL, add)
						}
						if !more {
							break
						}
					}
				}
			case "input":
				if hasAttr {
					for {
						k, v, more := z.TagAttr()
						if strings.EqualFold(string(k), "type") {
							switch strings.ToLower(strings.TrimSpace(string(v))) {
							case "file":
								add(TagUpload)
							case "password":
								if inForm {
									formPwCount++
								}
							}
						}
						if !more {
							break
						}
					}
				}
			}
		case html.EndTagToken:
			tn, _ := z.TagName()
			if strings.EqualFold(string(tn), "form") && inForm {
				if isLoginPasswordForm(formPwCount, formAction, formActionKind, docURL, baseURL, pageSkipSelfPostLogin) {
					add(TagLogin)
				}
				inForm = false
				formAction = ""
				formActionKind = ""
				formPwCount = 0
			}
		}
	}
}

func classifyFormAction(action string, docURL *url.URL, add func(string)) string {
	trimmed := strings.TrimSpace(action)
	if trimmed == "" {
		return ""
	}
	if docURL == nil && strings.HasPrefix(trimmed, "#") {
		return ""
	}
	var u *url.URL
	var err error
	if docURL != nil {
		u, err = docURL.Parse(trimmed)
	} else {
		u, err = url.Parse(trimmed)
	}
	if err != nil {
		return ""
	}
	segs := normalizeSegments(splitPathSegments(u.Path))
	kind := ""
	for i, seg := range segs {
		if _, ok := uploadSegments[seg]; ok {
			add(TagUpload)
		}
		if _, ok := registerSegments[seg]; ok {
			add(TagRegister)
			if kind == "" {
				kind = TagRegister
			}
		}
		if _, ok := passwordResetSegments[seg]; ok {
			add(TagPasswordReset)
			if kind == "" {
				kind = TagPasswordReset
			}
		}
		if _, ok := loginSegments[seg]; ok {
			add(TagLogin)
			if kind == "" {
				kind = TagLogin
			}
		}
		if i+1 < len(segs) {
			next := segs[i+1]
			if seg == "password" && (next == "reset" || next == "forgot" || next == "recover" || next == "change") {
				add(TagPasswordReset)
				if kind == "" {
					kind = TagPasswordReset
				}
			}
			if (seg == "forgot" || seg == "reset" || seg == "recover") && next == "password" {
				add(TagPasswordReset)
				if kind == "" {
					kind = TagPasswordReset
				}
			}
			if seg == "session" && next == "new" {
				add(TagLogin)
				if kind == "" {
					kind = TagLogin
				}
			}
		}
	}
	return kind
}

// effectiveRequestHeaderValue returns the header value sent on the wire when
// available (preserving crawler -H overrides on resp.Request.Header), falling
// back to result.Request.Headers when no HTTP response is attached.
func effectiveRequestHeaderValue(result *Result, name string) string {
	if result != nil && result.Response != nil && result.Response.Resp != nil &&
		result.Response.Resp.Request != nil && result.Response.Resp.Request.Header != nil {
		if v := result.Response.Resp.Request.Header.Get(name); v != "" {
			return v
		}
	}
	if result != nil && result.Request != nil {
		return headerValue(result.Request.Headers, name)
	}
	return ""
}

func headerValue(headers map[string]string, name string) string {
	for k, v := range headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func responseHeaderValue(resp *navigation.Response, name string) string {
	if resp == nil {
		return ""
	}
	if resp.Resp != nil && resp.Resp.Header != nil {
		if v := resp.Resp.Header.Get(name); v != "" {
			return v
		}
	}
	for k, v := range resp.Headers {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return ""
}

func containsLower(s, sub string) bool {
	if s == "" {
		return false
	}
	return strings.Contains(strings.ToLower(s), sub)
}

func hasAnyTag(resultTags, targets []string) bool {
	if len(resultTags) == 0 || len(targets) == 0 {
		return false
	}
	for _, target := range targets {
		t := strings.TrimSpace(target)
		if t == "" {
			continue
		}
		for _, rt := range resultTags {
			if strings.EqualFold(rt, t) {
				return true
			}
		}
	}
	return false
}
