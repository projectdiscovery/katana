package output

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"mime"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
)

const harRedacted = "[REDACTED]"

// harSensitiveHeaders hold credentials; a HAR file is meant to be shared
// and imported into other tools, so their values never reach it.
var harSensitiveHeaders = map[string]struct{}{
	"authorization":       {},
	"proxy-authorization": {},
	"cookie":              {},
	"set-cookie":          {},
}

// harURLHeaders carry URLs whose query parameters can contain credentials.
var harURLHeaders = map[string]struct{}{
	"location":         {},
	"referer":          {},
	"content-location": {},
}

// harSensitiveParams name credentials that travel in a query string or a
// request body. Names are compared in a compact form: lower case, without
// separators or a trailing [], so access_token, accessToken and access-token
// all match.
var harSensitiveParams = map[string]struct{}{
	"accesstoken":   {},
	"apikey":        {},
	"auth":          {},
	"authorization": {},
	"clientsecret":  {},
	"credential":    {},
	"credentials":   {},
	"idtoken":       {},
	"password":      {},
	"passwd":        {},
	"refreshtoken":  {},
	"secret":        {},
	"session":       {},
	"sessionid":     {},
	"signature":     {},
	"token":         {},
}

// harSensitiveParam reports whether a parameter name is a credential. For a
// bracketed name such as user[password] or session[token], the last segment
// is the name that matters, so the prefix does not hide it.
func harSensitiveParam(name string) bool {
	name = strings.TrimSuffix(name, "[]")
	if open := strings.LastIndex(name, "["); open >= 0 && strings.HasSuffix(name, "]") {
		name = name[open+1 : len(name)-1]
	}
	compact := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(name))
	_, ok := harSensitiveParams[compact]
	return ok
}

// harRedactURL redacts the values of sensitive query parameters. A HAR file is
// meant to be shared for debugging, so a token in the URL must not survive it.
// The raw string is returned unchanged when nothing matches.
func harRedactURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return harRedactRawURL(raw)
	}
	changed := false
	if user := parsed.User; user != nil {
		if _, hasPassword := user.Password(); hasPassword {
			parsed.User = url.UserPassword(user.Username(), harRedacted)
			changed = true
		}
	}
	// url.ParseQuery rejects ";" separators and drops pairs with invalid
	// percent-escapes, so a secret in such a query would survive. Redact
	// every pair from the raw text whenever parsing fails.
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		if redacted := harRedactRawQuery(parsed.RawQuery); redacted != parsed.RawQuery {
			parsed.RawQuery = redacted
			changed = true
		}
	} else if harRedactValues(query) {
		parsed.RawQuery = query.Encode()
		changed = true
	}
	fragment, escaped, ok := harRedactFragment(parsed.EscapedFragment())
	if !ok && parsed.Fragment != parsed.EscapedFragment() {
		// Percent-encoded delimiters (%3D, %3F) hide a pair from the escaped
		// form; read the decoded fragment as well.
		fragment, escaped, ok = harRedactFragment(parsed.Fragment)
	}
	if ok {
		parsed.Fragment = fragment
		parsed.RawFragment = escaped
		changed = true
	}
	if !changed {
		return raw
	}
	return parsed.String()
}

// harRedactFragment redacts sensitive parameters in an escaped fragment and
// returns both the decoded and the escaped forms. A plain anchor such as
// #password carries no value, so it is left alone.
func harRedactFragment(fragment string) (string, string, bool) {
	if fragment == "" {
		return "", "", false
	}
	prefix, query := harSplitFragment(fragment)
	if decoded, escaped, ok := harRedactFragmentQuery(prefix, query); ok || prefix == "" {
		return decoded, escaped, ok
	}
	// A "?" may sit inside a parameter value (#access_token=a?b): read the
	// whole fragment as parameters when the route split found nothing.
	return harRedactFragmentQuery("", fragment)
}

func harRedactFragmentQuery(prefix, query string) (string, string, bool) {
	if !strings.Contains(query, "=") {
		return "", "", false
	}
	values, err := url.ParseQuery(query)
	if err != nil {
		redacted := harRedactRawQuery(query)
		if redacted == query {
			return "", "", false
		}
		escaped := prefix + redacted
		decoded, err := url.PathUnescape(escaped)
		if err != nil {
			return "", "", false
		}
		return decoded, escaped, true
	}
	if !harRedactValues(values) {
		return "", "", false
	}
	encoded := strings.ReplaceAll(values.Encode(), "+", "%20")
	escaped := prefix + encoded
	decoded, err := url.PathUnescape(escaped)
	if err != nil {
		return "", "", false
	}
	return decoded, escaped, true
}

// harSplitFragment separates a route or parameter prefix from the query that
// follows the first "?".
func harSplitFragment(fragment string) (string, string) {
	if head, tail, ok := strings.Cut(fragment, "?"); ok {
		return head + "?", tail
	}
	return "", fragment
}

func harRedactRawURL(raw string) string {
	base, fragment, hasFragment := strings.Cut(raw, "#")
	path, query, hasQuery := strings.Cut(base, "?")
	changed := false
	if redacted, ok := harRedactRawUserinfo(path); ok {
		path = redacted
		changed = true
	}
	if hasQuery {
		if redacted := harRedactRawQuery(query); redacted != query {
			query = redacted
			changed = true
		}
	}
	if hasFragment {
		if redacted := harRedactRawFragment(fragment); redacted != fragment {
			fragment = redacted
			changed = true
		}
	}
	if !changed {
		return raw
	}
	out := path
	if hasQuery {
		out += "?" + query
	}
	if hasFragment {
		out += "#" + fragment
	}
	return out
}

func harRedactRawUserinfo(raw string) (string, bool) {
	scheme := strings.Index(raw, "://")
	if scheme < 0 {
		return raw, false
	}
	start := scheme + len("://")
	end := len(raw)
	if slash := strings.IndexByte(raw[start:], '/'); slash >= 0 {
		end = start + slash
	}
	authority := raw[start:end]
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return raw, false
	}
	userinfo := authority[:at]
	colon := strings.IndexByte(userinfo, ':')
	if colon < 0 {
		return raw, false
	}
	redacted := raw[:start] + userinfo[:colon+1] + url.QueryEscape(harRedacted) + authority[at:] + raw[end:]
	return redacted, true
}

func harRedactRawFragment(fragment string) string {
	prefix, query := harSplitFragment(fragment)
	if prefix != "" {
		if redacted := harRedactRawQuery(query); redacted != query {
			return prefix + redacted
		}
	}
	return harRedactRawQuery(fragment)
}

func harRedactRefresh(value string) string {
	target := utils.ParseRefreshTag(value)
	if target == "" {
		return value
	}
	idx := strings.Index(value, target)
	if idx < 0 {
		return value
	}
	redacted := harRedactURL(target)
	if redacted == target {
		return value
	}
	return value[:idx] + redacted + value[idx+len(target):]
}

func harRedactLink(value string) string {
	if !strings.Contains(value, "<") {
		return value
	}
	var b strings.Builder
	b.Grow(len(value))
	rest := value
	for {
		open := harNextLinkOpen(rest)
		if open < 0 {
			b.WriteString(rest)
			break
		}
		closing := strings.IndexByte(rest[open+1:], '>')
		if closing < 0 {
			b.WriteString(rest)
			break
		}
		closing += open + 1
		b.WriteString(rest[:open+1])
		b.WriteString(harRedactURL(rest[open+1 : closing]))
		b.WriteByte('>')
		rest = rest[closing+1:]
	}
	return b.String()
}

func harNextLinkOpen(value string) int {
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '"':
			if closing := harClosingQuote(value, i+1); closing >= 0 {
				i = closing
			}
		case '<':
			return i
		}
	}
	return -1
}

func harClosingQuote(value string, from int) int {
	for i := from; i < len(value); i++ {
		switch value[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

func harRedactValues(values url.Values) bool {
	changed := false
	for name, list := range values {
		if !harSensitiveParam(name) {
			continue
		}
		for i := range list {
			list[i] = harRedacted
		}
		changed = true
	}
	return changed
}

// harRedactPostData redacts sensitive fields in a form-encoded or JSON body.
// Any other body is returned unchanged.
func harRedactPostData(body, contentType string) string {
	mediaType := contentType
	if parsed, _, err := mime.ParseMediaType(contentType); err == nil {
		mediaType = parsed
	}
	switch mediaType {
	case "application/x-www-form-urlencoded":
		values, err := url.ParseQuery(body)
		if harRedactValues(values) {
			return values.Encode()
		}
		if err != nil {
			return harRedactRawForm(body)
		}
		return body
	case "application/json":
		var payload any
		dec := json.NewDecoder(strings.NewReader(body))
		dec.UseNumber()
		if err := dec.Decode(&payload); err != nil {
			return body
		}
		if !harRedactJSON(payload) {
			return body
		}
		redacted, err := json.Marshal(payload)
		if err != nil {
			return body
		}
		return string(redacted)
	}
	return body
}

func harRedactRawForm(body string) string {
	return harRedactRawPairs(body, "&")
}

func harRedactRawQuery(raw string) string {
	return harRedactRawPairs(raw, "&;")
}

// harRedactRawPairs redacts the values of sensitive names in a raw "k=v" list.
// It keeps the separators it saw, so text that url.ParseQuery cannot read still
// loses its secrets. The raw string is returned unchanged when nothing matches.
func harRedactRawPairs(raw, separators string) string {
	var b strings.Builder
	b.Grow(len(raw))
	start := 0
	for i := 0; i <= len(raw); i++ {
		if i < len(raw) && !strings.ContainsRune(separators, rune(raw[i])) {
			continue
		}
		part := raw[start:i]
		key, _, hasEq := strings.Cut(part, "=")
		decodedKey, err := url.QueryUnescape(key)
		if err != nil {
			decodedKey = key
		}
		if hasEq && harSensitiveParam(decodedKey) {
			b.WriteString(key)
			b.WriteByte('=')
			b.WriteString(url.QueryEscape(harRedacted))
		} else {
			b.WriteString(part)
		}
		if i < len(raw) {
			b.WriteByte(raw[i])
		}
		start = i + 1
	}
	return b.String()
}

// harGuessContentType names a body's format when the recorded headers carry no
// Content-Type. Go drops that header from the request that follows a 302/303
// redirect, but the crawler still records the original POST body, so redaction
// must still know what it holds.
func harGuessContentType(body string) string {
	trimmed := strings.TrimSpace(body)
	// A complete JSON value can be an object, an array, a string, a number or
	// a literal. Recognize all of them before the form fallback so a JSON
	// string that happens to hold "=" is kept byte for byte.
	if json.Valid([]byte(trimmed)) {
		return "application/json"
	}
	if strings.Contains(body, "=") {
		return "application/x-www-form-urlencoded"
	}
	return ""
}

func harRedactJSON(value any) bool {
	changed := false
	switch typed := value.(type) {
	case map[string]any:
		for key, inner := range typed {
			if harSensitiveParam(key) {
				typed[key] = harRedacted
				changed = true
				continue
			}
			if harRedactJSON(inner) {
				changed = true
			}
		}
	case []any:
		for _, inner := range typed {
			if harRedactJSON(inner) {
				changed = true
			}
		}
	}
	return changed
}

type harNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

type harRequest struct {
	Method      string         `json:"method"`
	URL         string         `json:"url"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []harNameValue `json:"cookies"`
	Headers     []harNameValue `json:"headers"`
	QueryString []harNameValue `json:"queryString"`
	PostData    *harPostData   `json:"postData,omitempty"`
	HeadersSize int            `json:"headersSize"`
	BodySize    int            `json:"bodySize"`
}

type harContent struct {
	Size     int    `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type harResponse struct {
	Status      int            `json:"status"`
	StatusText  string         `json:"statusText"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []harNameValue `json:"cookies"`
	Headers     []harNameValue `json:"headers"`
	Content     harContent     `json:"content"`
	RedirectURL string         `json:"redirectURL"`
	HeadersSize int            `json:"headersSize"`
	BodySize    int            `json:"bodySize"`
}

type harTimings struct {
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Cache           struct{}    `json:"cache"`
	Timings         harTimings  `json:"timings"`
}

// harWriter streams entries so a long crawl never holds them in memory;
// Close writes the closing brackets that make the file valid JSON.
type harWriter struct {
	mu       sync.Mutex
	file     *os.File
	writer   *bufio.Writer
	omitBody bool
	entries  int
	// pages holds the pages an entry has carried, by request and a digest of the
	// body, so a page a redirect chain ended on is written once: true marks a
	// page written for a chain, which the engine may still report itself
	pages map[harPage]bool
}

// newHARWriterFromHandle writes a HAR document through a descriptor the caller
// already opened and reserved.
func newHARWriterFromHandle(file *os.File, omitBody bool) (*harWriter, error) {
	w := &harWriter{file: file, writer: bufio.NewWriter(file), omitBody: omitBody}
	if _, err := w.writer.Write(harPrefix()); err != nil {
		_ = file.Close()
		return nil, err
	}
	return w, nil
}

// harPrefix is the log object up to its open entries array; entries are
// streamed after it and Close appends the closing brackets.
func harPrefix() []byte {
	var head struct {
		Log struct {
			Version string            `json:"version"`
			Creator map[string]string `json:"creator"`
			Entries []harEntry        `json:"entries"`
		} `json:"log"`
	}
	head.Log.Version = "1.2"
	head.Log.Creator = map[string]string{"name": "katana", "version": buildVersion()}
	head.Log.Entries = []harEntry{}
	data, _ := json.Marshal(head)
	return bytes.TrimSuffix(data, []byte("]}}"))
}

func buildVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "unknown"
}

func (w *harWriter) Write(result *Result) error {
	if !result.HasResponse() {
		return nil
	}
	data, err := json.Marshal(w.entry(result))
	if err != nil {
		return err
	}
	// a chain's entry that answers with an earlier hop does not carry the page
	// the chain ended on, so that page is written right after it, unless an
	// entry has carried it
	final, page := harFollowedFinal(result)
	w.mu.Lock()
	defer w.mu.Unlock()
	if final == nil {
		if page.url != "" {
			// the chain's entry already wrote this page, without the body of the
			// request the engine reports, so a report with a body is written
			if forChain := w.pages[page]; forChain && result.Request.Body == "" {
				w.rememberPage(page, false)
				return nil
			}
			w.rememberPage(page, false)
		}
		return w.writeEntry(data)
	}
	if err := w.writeEntry(data); err != nil {
		return err
	}
	if _, seen := w.pages[page]; seen {
		return nil
	}
	finalData, err := json.Marshal(w.entry(final))
	if err != nil {
		return err
	}
	w.rememberPage(page, true)
	return w.writeEntry(finalData)
}

// rememberPage records a page an entry carries. The caller holds w.mu.
func (w *harWriter) rememberPage(page harPage, forChain bool) {
	if w.pages == nil {
		w.pages = map[harPage]bool{}
	}
	w.pages[page] = forChain
}

// writeEntry appends one marshalled entry. The caller holds w.mu.
func (w *harWriter) writeEntry(data []byte) error {
	if w.entries > 0 {
		if err := w.writer.WriteByte(','); err != nil {
			return err
		}
	}
	w.entries++
	_, err := w.writer.Write(data)
	return err
}

// harPage names the page a response carries: the request that asked for it,
// which after a followed redirect is where the chain ended, without a fragment,
// and a digest of the body that was read.
type harPage struct {
	method string
	url    string
	digest [sha256.Size]byte
}

func harPageOf(resp *http.Response, body string) harPage {
	if resp == nil || resp.Request == nil || resp.Request.URL == nil {
		return harPage{}
	}
	page := *resp.Request.URL
	page.Fragment = ""
	method := resp.Request.Method
	if method == "" {
		method = http.MethodGet
	}
	return harPage{method: method, url: page.String(), digest: sha256.Sum256([]byte(body))}
}

// harFollowedFinal returns the result for the page a redirect chain ended on
// when the entry of result answers with an earlier hop, and the page the entry
// of result carries. The final response is the only one whose body was read.
// When the engine reports the redirect target itself, that entry carries the
// page. When it does not, as for a target already queued whose own fetch is
// then a duplicate page, nothing else would.
func harFollowedFinal(result *Result) (*Result, harPage) {
	resp := result.Response.Resp
	page := harPageOf(resp, result.Response.Body)
	if _, answered := harAnsweringResponse(resp, harSerializedURL(result.Request.URL)); answered || page.url == "" {
		return nil, page
	}
	return &Result{
		Timestamp: result.Timestamp,
		Request:   &navigation.Request{URL: resp.Request.URL.String(), Method: resp.Request.Method},
		Response:  result.Response,
	}, page
}

func (w *harWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.writer.WriteString("]}}\n"); err != nil {
		_ = w.file.Close()
		return err
	}
	if err := w.writer.Flush(); err != nil {
		_ = w.file.Close()
		return err
	}
	return w.file.Close()
}

// harSerializedURL returns the URL as Go writes it on a request, which is what
// the response chain holds. A seed typed with a raw unicode path or an
// unescaped space is escaped by then, and matching the typed spelling against
// the escaped one would miss the hop.
func harSerializedURL(raw string) string {
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return parsed.String()
}

// harAnsweringResponse returns the response of the redirect chain whose
// request names url, and whether that response is the final one. The walk goes
// back from the final response and keeps the earliest match: a chain can come
// back to the same URL, as POST /start -> 303 /start -> GET /start -> /final
// does, and the request the entry names is the first one made. A chain that
// does not name url at all answers with the final response, which is the only
// one whose body was read.
func harAnsweringResponse(resp *http.Response, url string) (*http.Response, bool) {
	if url == "" {
		return resp, true
	}
	// a chain that ends on url, as GET /start -> 302 /login -> 302 /start does,
	// answers with the final response: it is the page that was read
	if resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.String() == url {
		return resp, true
	}
	answer, final := resp, true
	for r := resp; r != nil; r = r.Request.Response {
		if r.Request == nil || r.Request.URL == nil {
			break
		}
		if r.Request.URL.String() == url {
			answer, final = r, r == resp
		}
	}
	return answer, final
}

func (w *harWriter) entry(result *Result) harEntry {
	resp := result.Response.Resp
	// a redirect chain leaves each hop's own answer on the request that
	// followed it: the entry names the URL katana asked for, so the answer to
	// look for is the one whose request names that URL, wherever in the chain
	// it sits
	// the seed can be spelled as it was typed while Go serializes the request
	// it sends, so the hop is matched on the serialized form and the entry
	// keeps the spelling that was recorded
	hop, answered := harAnsweringResponse(resp, harSerializedURL(result.Request.URL))
	// the Location is written as the server sent it, which is what the rest of
	// this file does with a header value
	redirectURL := harRedactURL(hop.Header.Get("Location"))
	started := result.Timestamp
	if started.IsZero() {
		started = time.Now()
	}

	request := harRequest{
		Method:      result.Request.Method,
		URL:         harRedactURL(result.Request.URL),
		Cookies:     []harNameValue{},
		Headers:     harHeaders(nil),
		QueryString: []harNameValue{},
		HeadersSize: -1,
		BodySize:    len(result.Request.Body),
	}
	// the request in the entry is the one the answer belongs to, so its
	// method and headers are the ones that were sent: a request that follows a
	// redirect is not the method the redirect's target was parsed with
	if hop.Request != nil {
		request.Method = hop.Request.Method
		request.Headers = harHeaders(hop.Request.Header)
		if hop.Request.URL != nil {
			request.URL = harRedactURL(hop.Request.URL.String())
			request.QueryString = harQuery(hop.Request.URL.Query())
		}
	}
	// the entry names the URL that was requested. A followed redirect leaves
	// the request on the destination, so reading the URL from it wrote the
	// redirect's target as the request and lost the hop that was made.
	if result.Request.URL != "" {
		request.URL = harRedactURL(result.Request.URL)
		if request.Method == "" {
			request.Method = result.Request.Method
		}
		if parsed, err := url.Parse(result.Request.URL); err == nil {
			request.QueryString = harQuery(parsed.Query())
		}
	}
	if hop.Request == nil && len(result.Request.Headers) > 0 {
		header := http.Header{}
		for name, value := range result.Request.Headers {
			header.Set(name, value)
		}
		request.Headers = harHeaders(header)
	}
	if request.Method == "" {
		request.Method = http.MethodGet
	}
	if result.Request.Body != "" {
		contentType := harHeaderValue(request.Headers, "Content-Type")
		redactType := contentType
		if redactType == "" {
			// The original request may still name the body's format even when
			// the request that carries the response lost it to a redirect.
			redactType = harOriginalContentType(result.Request.Headers)
		}
		if redactType == "" {
			redactType = harGuessContentType(result.Request.Body)
		}
		request.PostData = &harPostData{
			MimeType: contentType,
			Text:     harRedactPostData(result.Request.Body, redactType),
		}
	}

	httpVersion := hop.Proto
	if httpVersion == "" {
		httpVersion = "HTTP/1.1"
	}
	request.HTTPVersion = httpVersion

	// the body that was read is the final answer's. A hop the entry answers
	// with was never read, so its body is unknown rather than the body of the
	// page the chain ended on, and -1 is how a HAR says that.
	body := result.Response.Body
	bodySize := len(body)
	content := harContent{Size: bodySize, MimeType: hop.Header.Get("Content-Type")}
	if !answered {
		body, bodySize = "", -1
		content.Size = -1
	}
	if !w.omitBody {
		if utf8.ValidString(body) {
			content.Text = body
		} else {
			content.Text = base64.StdEncoding.EncodeToString([]byte(body))
			content.Encoding = "base64"
		}
	}

	return harEntry{
		StartedDateTime: started.Format(time.RFC3339Nano),
		Request:         request,
		Response: harResponse{
			Status:      hop.StatusCode,
			StatusText:  http.StatusText(hop.StatusCode),
			HTTPVersion: httpVersion,
			Cookies:     []harNameValue{},
			Headers:     harHeaders(hop.Header),
			Content:     content,
			RedirectURL: redirectURL,
			HeadersSize: -1,
			BodySize:    bodySize,
		},
	}
}

func harHeaders(header http.Header) []harNameValue {
	values := []harNameValue{}
	names := make([]string, 0, len(header))
	for name := range header {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		lower := strings.ToLower(name)
		for _, value := range header[name] {
			if _, ok := harSensitiveHeaders[lower]; ok {
				value = harRedacted
			} else if lower == "refresh" {
				value = harRedactRefresh(value)
			} else if lower == "link" {
				value = harRedactLink(value)
			} else if _, ok := harURLHeaders[lower]; ok {
				value = harRedactURL(value)
			}
			values = append(values, harNameValue{Name: name, Value: value})
		}
	}
	return values
}

func harQuery(query url.Values) []harNameValue {
	values := []harNameValue{}
	names := make([]string, 0, len(query))
	for name := range query {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, value := range query[name] {
			if harSensitiveParam(name) {
				value = harRedacted
			}
			values = append(values, harNameValue{Name: name, Value: value})
		}
	}
	return values
}

// harOriginalContentType reads a header from the request the crawler recorded
// before it followed any redirect. Go drops Content-Type from the request after
// a 302 or 303, so this is the only place the original type survives.
func harOriginalContentType(headers map[string]string) string {
	for name, value := range headers {
		if strings.EqualFold(name, "Content-Type") {
			return value
		}
	}
	return ""
}

func harHeaderValue(headers []harNameValue, name string) string {
	for _, header := range headers {
		if strings.EqualFold(header.Name, name) {
			return header.Value
		}
	}
	return ""
}
