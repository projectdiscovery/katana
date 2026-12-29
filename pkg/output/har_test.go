package output

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils/extensions"
	"github.com/stretchr/testify/require"
)

type harFile struct {
	Log struct {
		Version string `json:"version"`
		Creator struct {
			Name string `json:"name"`
		} `json:"creator"`
		Entries []harEntry `json:"entries"`
	} `json:"log"`
}

func harResult(rawURL, body string) *Result {
	u, _ := url.Parse(rawURL)
	req := &http.Request{
		Method: http.MethodGet,
		URL:    u,
		Header: http.Header{
			"Authorization": {"Bearer secret-token"},
			"Cookie":        {"session=abc"},
			"User-Agent":    {"katana-test"},
		},
	}
	return &Result{
		Timestamp: time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC),
		Request:   &navigation.Request{Method: http.MethodGet, URL: rawURL},
		Response: &navigation.Response{
			Resp: &http.Response{
				StatusCode: http.StatusOK,
				Proto:      "HTTP/1.1",
				Request:    req,
				Header: http.Header{
					"Content-Type": {"text/html"},
					"Set-Cookie":   {"session=xyz", "theme=dark"},
				},
			},
			Body: body,
		},
	}
}

func readHAR(t *testing.T, path string) harFile {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var har harFile
	require.NoError(t, json.Unmarshal(data, &har), string(data))
	return har
}

func TestHARWriterEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	require.NoError(t, writer.Write(harResult("http://example.com/a?id=1&q=x", "<a href=/b>b</a>")))
	require.NoError(t, writer.Write(harResult("http://example.com/logo.bin", "\xff\xfe\x00")))
	// discovered but never requested: nothing to put in a HAR entry
	require.NoError(t, writer.Write(&Result{Request: &navigation.Request{Method: http.MethodGet, URL: "http://example.com/c"}}))
	require.NoError(t, writer.Close())

	har := readHAR(t, path)
	require.Equal(t, "1.2", har.Log.Version)
	require.Equal(t, "katana", har.Log.Creator.Name)
	require.Len(t, har.Log.Entries, 2)

	first := har.Log.Entries[0]
	require.Equal(t, "2026-12-10T09:00:00Z", first.StartedDateTime)
	require.Equal(t, "http://example.com/a?id=1&q=x", first.Request.URL)
	require.Equal(t, []harNameValue{{"id", "1"}, {"q", "x"}}, first.Request.QueryString)
	require.Equal(t, []harNameValue{
		{"Authorization", harRedacted},
		{"Cookie", harRedacted},
		{"User-Agent", "katana-test"},
	}, first.Request.Headers)
	require.Equal(t, []harNameValue{
		{"Content-Type", "text/html"},
		{"Set-Cookie", harRedacted},
		{"Set-Cookie", harRedacted},
	}, first.Response.Headers)
	require.Equal(t, 200, first.Response.Status)
	require.Equal(t, "OK", first.Response.StatusText)
	require.Equal(t, "<a href=/b>b</a>", first.Response.Content.Text)
	require.Empty(t, first.Response.Content.Encoding)

	binary := har.Log.Entries[1].Response.Content
	require.Equal(t, "base64", binary.Encoding)
	require.Equal(t, "//4A", binary.Text)
}

func TestHARWriterOmitBody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, OmitBody: true, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	result := harResult("http://example.com/", "<html>body</html>")
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	content := readHAR(t, path).Log.Entries[0].Response.Content
	require.Empty(t, content.Text)
	require.Equal(t, len("<html>body</html>"), content.Size)
	require.Equal(t, "<html>body</html>", result.Response.Body)
}

func TestHARWriterEmptyCrawlIsValid(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	require.NoError(t, writer.Close())
	require.Empty(t, readHAR(t, path).Log.Entries)
}

func TestHARWriterSkipsFilteredResults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{
		HARFile:            path,
		ExtensionValidator: extensions.NewValidator(nil, []string{"png"}, true),
	})
	require.NoError(t, err)
	require.Error(t, writer.Write(harResult("http://example.com/image.png", "x")))
	require.NoError(t, writer.Write(harResult("http://example.com/page", "y")))
	require.NoError(t, writer.Close())

	entries := readHAR(t, path).Log.Entries
	require.Len(t, entries, 1)
	require.Equal(t, "http://example.com/page", entries[0].Request.URL)
}

func TestHARWriterRedactsSensitiveQueryValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	require.NoError(t, writer.Write(harResult("http://example.com/cb?access_token=abc123&state=s", "ok")))
	require.NoError(t, writer.Close())

	entry := readHAR(t, path).Log.Entries[0]
	require.Equal(t, "http://example.com/cb?access_token=%5BREDACTED%5D&state=s", entry.Request.URL)
	require.Equal(t, []harNameValue{{"access_token", harRedacted}, {"state", "s"}}, entry.Request.QueryString)
}

func TestHARWriterRedactsSensitiveFormValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	result := harResult("http://example.com/login", "ok")
	result.Request.Method = http.MethodPost
	result.Request.Body = "username=bob&password=hunter2"
	result.Response.Resp.Request.Method = http.MethodPost
	result.Response.Resp.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	postData := readHAR(t, path).Log.Entries[0].Request.PostData
	require.NotNil(t, postData)
	require.Equal(t, "password=%5BREDACTED%5D&username=bob", postData.Text)
}

// Rails and PHP style names put the credential in the last bracket segment.
func TestHARWriterRedactsBracketedFormNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	result := harResult("http://example.com/login", "ok")
	result.Request.Method = http.MethodPost
	result.Request.Body = "user[password]=katanaP%40ssw0rd1&user[name]=bob&session[token]=t0k3n&password=hunter2"
	result.Response.Resp.Request.Method = http.MethodPost
	result.Response.Resp.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	postData := readHAR(t, path).Log.Entries[0].Request.PostData
	require.NotNil(t, postData)
	require.NotContains(t, postData.Text, "katanaP")
	require.NotContains(t, postData.Text, "t0k3n")
	require.NotContains(t, postData.Text, "hunter2")
	require.Contains(t, postData.Text, "user%5Bname%5D=bob")
}

func TestHARSensitiveParamLastBracketSegment(t *testing.T) {
	for name, want := range map[string]bool{
		"user[password]":     true,
		"session[token]":     true,
		"user[access_token]": true,
		"password[]":         true,
		"user[password][]":   true,
		"user[name]":         false,
		"password_hint":      false,
		"[]":                 false,
	} {
		require.Equal(t, want, harSensitiveParam(name), name)
	}
}

func TestHARWriterRedactsSensitiveJSONValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	result := harResult("http://example.com/api", "ok")
	result.Request.Method = http.MethodPost
	result.Request.Body = `{"user":"bob","payload":{"token":"abc","realm":"x"},"items":[{"api_key":"k"}]}`
	result.Response.Resp.Request.Method = http.MethodPost
	result.Response.Resp.Request.Header.Set("Content-Type", "application/json")
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	postData := readHAR(t, path).Log.Entries[0].Request.PostData
	require.NotNil(t, postData)
	require.Equal(t, `{"items":[{"api_key":"[REDACTED]"}],"payload":{"realm":"x","token":"[REDACTED]"},"user":"bob"}`, postData.Text)
}

func TestHARWriterKeepsPublicParameters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	result := harResult("http://example.com/search?q=x&page=2", "ok")
	result.Request.Body = "q=x&page=2"
	result.Response.Resp.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	entry := readHAR(t, path).Log.Entries[0]
	require.Equal(t, "http://example.com/search?q=x&page=2", entry.Request.URL)
	require.Equal(t, "q=x&page=2", entry.Request.PostData.Text)
}

func TestHARWriterRedactsMalformedFormBody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	r1 := harResult("http://example.com/login", "ok")
	r1.Request.Method = http.MethodPost
	r1.Request.Body = "username=bob&password=hunter2&x=%zz"
	r1.Response.Resp.Request.Method = http.MethodPost
	r1.Response.Resp.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.NoError(t, writer.Write(r1))

	r2 := harResult("http://example.com/login", "ok")
	r2.Request.Method = http.MethodPost
	r2.Request.Body = "username=bob&password=%zzsecret"
	r2.Response.Resp.Request.Method = http.MethodPost
	r2.Response.Resp.Request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	require.NoError(t, writer.Write(r2))
	require.NoError(t, writer.Close())

	entries := readHAR(t, path).Log.Entries
	require.Len(t, entries, 2)
	require.Equal(t, "password=%5BREDACTED%5D&username=bob", entries[0].Request.PostData.Text)
	require.Equal(t, "username=bob&password=%5BREDACTED%5D", entries[1].Request.PostData.Text)
}

func TestHARWriterPreservesLargeJSONIntegers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	result := harResult("http://example.com/api", "ok")
	result.Request.Method = http.MethodPost
	result.Request.Body = `{"id":12345678901234567891,"token":"abc"}`
	result.Response.Resp.Request.Method = http.MethodPost
	result.Response.Resp.Request.Header.Set("Content-Type", "application/json")
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	postData := readHAR(t, path).Log.Entries[0].Request.PostData
	require.NotNil(t, postData)
	require.Equal(t, `{"id":12345678901234567891,"token":"[REDACTED]"}`, postData.Text)
}

func TestHARWriterRedactsSemicolonQueryValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	result := harResult("http://example.com/p?token=abc;q=1", "ok")
	result.Response.Resp.Request.Header.Del("Content-Type")
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	entry := readHAR(t, path).Log.Entries[0]
	require.Equal(t, "http://example.com/p?token=%5BREDACTED%5D;q=1", entry.Request.URL)
}

func TestHARWriterRedactsBodyWithoutContentType(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	form := harResult("http://example.com/login", "ok")
	form.Request.Method = http.MethodPost
	form.Request.Body = "username=bob&password=hunter2"
	require.NoError(t, writer.Write(form))

	doc := harResult("http://example.com/api", "ok")
	doc.Request.Method = http.MethodPost
	doc.Request.Body = `{"user":"bob","token":"abc"}`
	require.NoError(t, writer.Write(doc))
	require.NoError(t, writer.Close())

	entries := readHAR(t, path).Log.Entries
	require.Len(t, entries, 2)
	require.Equal(t, "password=%5BREDACTED%5D&username=bob", entries[0].Request.PostData.Text)
	require.Equal(t, `{"token":"[REDACTED]","user":"bob"}`, entries[1].Request.PostData.Text)
}

func TestHARWriterUsesOriginalContentTypeAfterRedirect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	result := harResult("http://example.com/login", "ok")
	result.Request.Method = http.MethodPost
	// A 302 or 303 drops Content-Type from the request that carries the
	// response, but the original request still names the body's format. This
	// body is also a valid JSON string, so sniffing it would keep it whole.
	result.Request.Body = `"&password=secret"`
	result.Request.Headers = map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	postData := readHAR(t, path).Log.Entries[0].Request.PostData
	require.NotNil(t, postData)
	require.NotContains(t, postData.Text, "secret")
	require.Contains(t, postData.Text, "password=%5BREDACTED%5D")
}

func TestHARWriterKeepsJSONStringBodyWithoutContentType(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)
	result := harResult("http://example.com/api", "ok")
	result.Request.Method = http.MethodPost
	result.Request.Body = `"hello&token=public"`
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	postData := readHAR(t, path).Log.Entries[0].Request.PostData
	require.NotNil(t, postData)
	require.Equal(t, `"hello&token=public"`, postData.Text)
}

func TestHARWriterRedactsMalformedQueryValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	urls := []string{
		"http://example.com/cb?user=bob&password=%zzsecret",
		"http://example.com/cb?token=abc&password=%zzsecret",
		"http://example.com/search?q=%zz&page=2",
	}
	for _, u := range urls {
		res := harResult(u, "ok")
		res.Response.Resp.Request.Header.Del("Content-Type")
		require.NoError(t, writer.Write(res))
	}
	require.NoError(t, writer.Close())

	entries := readHAR(t, path).Log.Entries
	require.Len(t, entries, 3)
	require.Equal(t, "http://example.com/cb?user=bob&password=%5BREDACTED%5D", entries[0].Request.URL)
	require.NotContains(t, entries[0].Request.URL, "secret")
	require.Equal(t, "http://example.com/cb?token=%5BREDACTED%5D&password=%5BREDACTED%5D", entries[1].Request.URL)
	require.Equal(t, "http://example.com/search?q=%zz&page=2", entries[2].Request.URL)
}

func TestHARWriterRedactsSensitiveURLHeaders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	result := harResult("https://example.com/start", "ok")
	result.Response.Resp.StatusCode = http.StatusFound
	result.Response.Resp.Request.Header.Set("Referer", "https://example.com/auth?access_token=refsecret&tab=1")
	result.Response.Resp.Header.Set("Location", "https://example.com/cb?token=locsecret&state=ok")
	result.Response.Resp.Header.Set("Content-Location", "/reset?api_key=clsecret&page=2")
	require.NoError(t, writer.Write(result))

	publicRes := harResult("https://example.com/public", "ok")
	publicRes.Response.Resp.Request.Header.Set("Referer", "https://example.com/list?page=2")
	publicRes.Response.Resp.Header.Set("Location", "/next?page=3")
	require.NoError(t, writer.Write(publicRes))
	require.NoError(t, writer.Close())

	entries := readHAR(t, path).Log.Entries
	require.Len(t, entries, 2)

	first := entries[0]
	require.Equal(t, "https://example.com/cb?state=ok&token=%5BREDACTED%5D", first.Response.RedirectURL)
	require.NotContains(t, first.Response.RedirectURL, "locsecret")
	require.Contains(t, first.Request.Headers, harNameValue{Name: "Referer", Value: "https://example.com/auth?access_token=%5BREDACTED%5D&tab=1"})
	require.Contains(t, first.Response.Headers, harNameValue{Name: "Location", Value: "https://example.com/cb?state=ok&token=%5BREDACTED%5D"})
	require.Contains(t, first.Response.Headers, harNameValue{Name: "Content-Location", Value: "/reset?api_key=%5BREDACTED%5D&page=2"})

	second := entries[1]
	require.Equal(t, "/next?page=3", second.Response.RedirectURL)
	require.Contains(t, second.Request.Headers, harNameValue{Name: "Referer", Value: "https://example.com/list?page=2"})
	require.Contains(t, second.Response.Headers, harNameValue{Name: "Location", Value: "/next?page=3"})
}

func TestHARWriterRedactsURLUserinfoPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	result := harResult("https://user:reqsecret@example.com/start?tab=1", "ok")
	result.Response.Resp.Header.Set("Location", "https://alice:locsecret@example.com/cb?state=ok")
	result.Response.Resp.Header.Set("Content-Location", "https://onlyuser@example.com/page")
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	entry := readHAR(t, path).Log.Entries[0]
	require.Equal(t, "https://user:%5BREDACTED%5D@example.com/start?tab=1", entry.Request.URL)
	require.Equal(t, "https://alice:%5BREDACTED%5D@example.com/cb?state=ok", entry.Response.RedirectURL)
	require.Contains(t, entry.Response.Headers, harNameValue{Name: "Location", Value: "https://alice:%5BREDACTED%5D@example.com/cb?state=ok"})
	require.Contains(t, entry.Response.Headers, harNameValue{Name: "Content-Location", Value: "https://onlyuser@example.com/page"})
	require.NotContains(t, entry.Request.URL, "reqsecret")
	require.NotContains(t, entry.Response.RedirectURL, "locsecret")
}

func TestHARWriterRedactsSensitiveURLFragments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	result := harResult("https://example.com/start#access_token=reqsecret&state=ok", "ok")
	result.Response.Resp.Request.Header.Set("Referer", "https://app.example/cb#/route?api_key=refsecret&page=2")
	result.Response.Resp.Header.Set("Location", "https://app.example/cb#token=locsecret&state=ok")
	result.Response.Resp.Header.Set("Content-Location", "https://app.example/cb#section")
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	entry := readHAR(t, path).Log.Entries[0]
	require.Equal(t, "https://example.com/start#access_token=%5BREDACTED%5D&state=ok", entry.Request.URL)
	require.Equal(t, "https://app.example/cb#state=ok&token=%5BREDACTED%5D", entry.Response.RedirectURL)
	require.Contains(t, entry.Response.Headers, harNameValue{Name: "Location", Value: "https://app.example/cb#state=ok&token=%5BREDACTED%5D"})
	require.Contains(t, entry.Response.Headers, harNameValue{Name: "Content-Location", Value: "https://app.example/cb#section"})
	require.Contains(t, entry.Request.Headers, harNameValue{Name: "Referer", Value: "https://app.example/cb#/route?api_key=%5BREDACTED%5D&page=2"})
	require.NotContains(t, entry.Request.URL, "reqsecret")
	require.NotContains(t, entry.Response.RedirectURL, "locsecret")
}

func TestHARWriterKeepsBareAnchorsAndEscapedFragmentDelimiters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	cases := []struct {
		url  string
		want string
	}{
		{"https://example.com/start#password", "https://example.com/start#password"},
		{"https://example.com/start#token", "https://example.com/start#token"},
		{"https://example.com/start#password=alpha%26omega&state=ok", "https://example.com/start#password=%5BREDACTED%5D&state=ok"},
		{"https://example.com/start#state=a%26b%3Dc&token=fragsecret", "https://example.com/start#state=a%26b%3Dc&token=%5BREDACTED%5D"},
		{"https://example.com/start#token=abc?def&state=ok", "https://example.com/start#state=ok&token=%5BREDACTED%5D"},
	}
	for _, tc := range cases {
		require.NoError(t, writer.Write(harResult(tc.url, "ok")))
	}
	require.NoError(t, writer.Close())

	entries := readHAR(t, path).Log.Entries
	require.Len(t, entries, len(cases))
	for i, tc := range cases {
		require.Equal(t, tc.want, entries[i].Request.URL)
		require.NotContains(t, entries[i].Request.URL, "fragsecret")
	}
}

func TestHARWriterRedactsQueryOfUnparseableURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	result := harResult("https://example.com/start", "ok")
	result.Response.Resp.Header.Set("Location", "/bad%zz?token=locsecret&state=ok#access_token=fragsecret")
	result.Response.Resp.Header.Set("Content-Location", "/bad%zz?api_key=clsecret&page=2")
	require.NoError(t, writer.Write(result))

	publicRes := harResult("https://example.com/start", "ok")
	publicRes.Response.Resp.Header.Set("Content-Location", "/bad%zz?page=2")
	require.NoError(t, writer.Write(publicRes))
	require.NoError(t, writer.Close())

	entries := readHAR(t, path).Log.Entries
	require.Len(t, entries, 2)

	first := entries[0]
	require.Equal(t, "/bad%zz?token=%5BREDACTED%5D&state=ok#access_token=%5BREDACTED%5D", first.Response.RedirectURL)
	require.Contains(t, first.Response.Headers, harNameValue{Name: "Location", Value: "/bad%zz?token=%5BREDACTED%5D&state=ok#access_token=%5BREDACTED%5D"})
	require.Contains(t, first.Response.Headers, harNameValue{Name: "Content-Location", Value: "/bad%zz?api_key=%5BREDACTED%5D&page=2"})
	require.NotContains(t, first.Response.RedirectURL, "locsecret")

	require.Contains(t, entries[1].Response.Headers, harNameValue{Name: "Content-Location", Value: "/bad%zz?page=2"})
}

func TestHARWriterRedactsSupportedRefreshForms(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	cases := []struct {
		in   string
		want string
	}{
		{"0; url = /cb?token=spaced&page=2", "0; url = /cb?page=2&token=%5BREDACTED%5D"},
		{"0; /cb?token=bare&page=2", "0; /cb?page=2&token=%5BREDACTED%5D"},
		{"0; url='/cb?token=single&page=2'", "0; url='/cb?page=2&token=%5BREDACTED%5D'"},
		{"0; url='/cb?page=2'", "0; url='/cb?page=2'"},
	}
	for _, tc := range cases {
		result := harResult("https://example.com/start", "ok")
		result.Response.Resp.Header.Set("Refresh", tc.in)
		require.NoError(t, writer.Write(result))
	}
	require.NoError(t, writer.Close())

	entries := readHAR(t, path).Log.Entries
	require.Len(t, entries, len(cases))
	for i, tc := range cases {
		require.Contains(t, entries[i].Response.Headers, harNameValue{Name: "Refresh", Value: tc.want})
	}
}

func TestHARWriterSkipsQuotedLinkParameters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	result := harResult("https://example.com/start", "ok")
	result.Response.Resp.Header.Set("Link", `</one>; title="<?", </two?token=linksecret>; rel="next"`)
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	entry := readHAR(t, path).Log.Entries[0]
	require.Contains(t, entry.Response.Headers, harNameValue{Name: "Link", Value: `</one>; title="<?", </two?token=%5BREDACTED%5D>; rel="next"`})
	require.NotContains(t, entry.Response.Headers, harNameValue{Name: "Link", Value: `</one>; title="<?", </two?token=linksecret>; rel="next"`})
}

func TestHARWriterRedactsUserinfoPasswordInUnparseableURL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	result := harResult("https://example.com/start", "ok")
	result.Response.Resp.Header.Set("Location", "http://user:malformed@example.com/bad%zz?token=locsecret&page=2")
	result.Response.Resp.Header.Set("Content-Location", "http://user:p@ss@example.com/bad%zz")
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	entry := readHAR(t, path).Log.Entries[0]
	require.Equal(t, "http://user:%5BREDACTED%5D@example.com/bad%zz?token=%5BREDACTED%5D&page=2", entry.Response.RedirectURL)
	require.Contains(t, entry.Response.Headers, harNameValue{Name: "Location", Value: "http://user:%5BREDACTED%5D@example.com/bad%zz?token=%5BREDACTED%5D&page=2"})
	require.Contains(t, entry.Response.Headers, harNameValue{Name: "Content-Location", Value: "http://user:%5BREDACTED%5D@example.com/bad%zz"})
	require.NotContains(t, entry.Response.RedirectURL, "malformed")
}

func TestHARWriterRedactsRefreshAndLinkHeaderURLs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawl.har")
	writer, err := New(Options{HARFile: path, ExtensionValidator: extensions.NewValidator(nil, nil, true)})
	require.NoError(t, err)

	result := harResult("https://example.com/start", "ok")
	result.Response.Resp.Header.Set("Refresh", "0; url=/cb?token=refreshsecret&page=2")
	result.Response.Resp.Header.Set("Link", `</next?api_key=linksecret&page=2>; rel="next", </last?page=3>; rel="last"`)
	require.NoError(t, writer.Write(result))

	quoted := harResult("https://example.com/start", "ok")
	quoted.Response.Resp.Header.Set("Refresh", `5; url="https://example.com/cb?token=qsecret&page=2"`)
	quoted.Response.Resp.Header.Set("Link", `</next?page=2>; rel=next`)
	require.NoError(t, writer.Write(quoted))
	require.NoError(t, writer.Close())

	entries := readHAR(t, path).Log.Entries
	require.Len(t, entries, 2)

	first := entries[0]
	require.Contains(t, first.Response.Headers, harNameValue{Name: "Refresh", Value: "0; url=/cb?page=2&token=%5BREDACTED%5D"})
	require.Contains(t, first.Response.Headers, harNameValue{Name: "Link", Value: `</next?api_key=%5BREDACTED%5D&page=2>; rel="next", </last?page=3>; rel="last"`})

	second := entries[1]
	require.Contains(t, second.Response.Headers, harNameValue{Name: "Refresh", Value: `5; url="https://example.com/cb?page=2&token=%5BREDACTED%5D"`})
	require.Contains(t, second.Response.Headers, harNameValue{Name: "Link", Value: `</next?page=2>; rel=next`})
	require.NotContains(t, first.Response.Headers, harNameValue{Name: "Refresh", Value: "0; url=/cb?token=refreshsecret&page=2"})
}

func TestHARRedactURLFragmentNestedAndEncoded(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"nested query after parameter", "https://app.example/#next=/cb?token=secret", "https://app.example/#next=/cb?token=%5BREDACTED%5D"},
		{"nested url after parameter", "https://app.example/#redirect=https://x.example/cb?access_token=secret&a=1", "https://app.example/#redirect=https://x.example/cb?a=1&access_token=%5BREDACTED%5D"},
		{"encoded equals", "https://example.com/start#password%3Dsecret", "https://example.com/start#password=%5BREDACTED%5D"},
		{"encoded nested query", "https://example.com/start#redirect=https%3A%2F%2Fapp.example%2Fcb%3Ftoken%3Dsecret", "https://example.com/start#redirect=https://app.example/cb?token=%5BREDACTED%5D"},
		{"literal question mark in value", "https://app.example/cb#access_token=s3cr?t&state=ok", "https://app.example/cb#access_token=%5BREDACTED%5D&state=ok"},
		{"plain anchor", "https://app.example/doc#password", "https://app.example/doc#password"},
		{"unparseable nested query", "https://app.example/bad%zz#next=/cb?token=secret", "https://app.example/bad%zz#next=/cb?token=%5BREDACTED%5D"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := harRedactURL(tt.in)
			require.Equal(t, tt.want, got)
			require.NotContains(t, got, "secret")
		})
	}
}

// A followed redirect leaves resp.Request on the destination. Reading the
// entry's URL from there named the target as the request and lost the hop
// that was actually made.
func TestHAREntryNamesTheRequestedURLNotTheRedirectTarget(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "out.har")
	writer, err := New(Options{
		HARFile:            outFile,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
		FieldConfig:        writeFieldConfig(t),
	})
	require.NoError(t, err)
	final, _ := url.Parse("http://example.com/final")
	result := &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com/start", Method: http.MethodGet},
		Response: &navigation.Response{
			Resp: &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Request:    &http.Request{Method: http.MethodGet, URL: final},
			},
		},
	}
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(outFile)
	require.NoError(t, err)
	var har struct {
		Log struct {
			Entries []struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
			} `json:"entries"`
		} `json:"log"`
	}
	require.NoError(t, json.Unmarshal(data, &har))
	require.Len(t, har.Log.Entries, 1)
	require.Equal(t, "http://example.com/start", har.Log.Entries[0].Request.URL)
}

// A redirect chain leaves the hop's own answer on the request that followed
// it. The entry for the URL that was asked for carries that answer, with its
// status and where it pointed, so a HAR shows the chain rather than three
// final answers.
func TestHAREntryRecordsTheRedirectHopItMade(t *testing.T) {
	outFile := filepath.Join(t.TempDir(), "out.har")
	writer, err := New(Options{
		HARFile:            outFile,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
		FieldConfig:        writeFieldConfig(t),
	})
	require.NoError(t, err)
	startURL, _ := url.Parse("http://example.com/start")
	finalURL, _ := url.Parse("http://example.com/final")
	hop := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"/final"}},
		Request:    &http.Request{Method: http.MethodGet, URL: startURL},
	}
	final := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Request:    &http.Request{Method: http.MethodGet, URL: finalURL, Response: hop},
	}
	result := &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com/start", Method: http.MethodGet},
		Response:  &navigation.Response{Resp: final},
	}
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(outFile)
	require.NoError(t, err)
	var har struct {
		Log struct {
			Entries []struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
				Response struct {
					Status      int    `json:"status"`
					RedirectURL string `json:"redirectURL"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	require.NoError(t, json.Unmarshal(data, &har))
	require.Len(t, har.Log.Entries, 2, "the hop and the page the chain ended on")
	require.Equal(t, "http://example.com/start", har.Log.Entries[0].Request.URL)
	require.Equal(t, http.StatusFound, har.Log.Entries[0].Response.Status, "the hop's own status")
	require.Equal(t, "/final", har.Log.Entries[0].Response.RedirectURL, "the Location as the server sent it")
}

// harEntriesOf writes one result to a HAR file and reads the entries back.
func harEntriesOf(t *testing.T, result *Result) []struct {
	Request struct {
		Method string `json:"method"`
		URL    string `json:"url"`
	} `json:"request"`
	Response struct {
		Status      int    `json:"status"`
		RedirectURL string `json:"redirectURL"`
		BodySize    int    `json:"bodySize"`
		Content     struct {
			Size     int    `json:"size"`
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
		} `json:"content"`
	} `json:"response"`
} {
	t.Helper()
	outFile := filepath.Join(t.TempDir(), "out.har")
	writer, err := New(Options{
		HARFile:            outFile,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
		FieldConfig:        writeFieldConfig(t),
	})
	require.NoError(t, err)
	require.NoError(t, writer.Write(result))
	require.NoError(t, writer.Close())

	data, err := os.ReadFile(outFile)
	require.NoError(t, err)
	var har struct {
		Log struct {
			Entries []struct {
				Request struct {
					Method string `json:"method"`
					URL    string `json:"url"`
				} `json:"request"`
				Response struct {
					Status      int    `json:"status"`
					RedirectURL string `json:"redirectURL"`
					BodySize    int    `json:"bodySize"`
					Content     struct {
						Size     int    `json:"size"`
						MimeType string `json:"mimeType"`
						Text     string `json:"text"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	require.NoError(t, json.Unmarshal(data, &har))
	return har.Log.Entries
}

// The answer to the request in an entry is the one whose request names that
// URL. A chain of two redirects left the last redirect's answer on the seed,
// so a 301 recorded as the 302 that followed it.
func TestHAREntryAnswersWithTheHopThatNamesTheRequest(t *testing.T) {
	startURL, _ := url.Parse("http://example.com/start")
	middleURL, _ := url.Parse("http://example.com/a")
	finalURL, _ := url.Parse("http://example.com/final")
	first := &http.Response{
		StatusCode: http.StatusMovedPermanently,
		Header:     http.Header{"Location": []string{"/a"}},
		Request:    &http.Request{Method: http.MethodGet, URL: startURL},
	}
	second := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"/final"}},
		Request:    &http.Request{Method: http.MethodGet, URL: middleURL, Response: first},
	}
	final := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Request:    &http.Request{Method: http.MethodGet, URL: finalURL, Response: second},
	}
	entries := harEntriesOf(t, &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com/start", Method: http.MethodGet},
		Response:  &navigation.Response{Resp: final},
	})
	require.Len(t, entries, 2, "the hop and the page the chain ended on")
	require.Equal(t, http.StatusMovedPermanently, entries[0].Response.Status, "the answer to the seed, not the second redirect")
	require.Equal(t, "/a", entries[0].Response.RedirectURL)
}

// A request that follows a 307 keeps its method, and the entry that names that
// request keeps it too rather than the GET the redirect target was parsed with.
func TestHAREntryKeepsTheMethodTheFinalRequestUsed(t *testing.T) {
	finalURL, _ := url.Parse("http://example.com/final")
	hop := &http.Response{
		StatusCode: http.StatusTemporaryRedirect,
		Header:     http.Header{"Location": []string{"/final"}},
		Request:    &http.Request{Method: http.MethodPost, URL: &url.URL{Scheme: "http", Host: "example.com", Path: "/start"}},
	}
	final := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Request:    &http.Request{Method: http.MethodPost, URL: finalURL, Response: hop},
	}
	entries := harEntriesOf(t, &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com/final", Method: http.MethodGet},
		Response:  &navigation.Response{Resp: final},
	})
	require.Len(t, entries, 1)
	require.Equal(t, http.MethodPost, entries[0].Request.Method, "the method the request was sent with")
}

// The status, headers and body of an entry belong to one response. The hop's
// answer was never read, so its body is unknown and the final page's body and
// content type do not stand in for it.
func TestHAREntryKeepsTheHopBodyAndMetadataTogether(t *testing.T) {
	startURL, _ := url.Parse("http://example.com/start")
	finalURL, _ := url.Parse("http://example.com/final")
	hop := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"/final"}, "Content-Type": []string{"text/plain"}},
		Request:    &http.Request{Method: http.MethodGet, URL: startURL},
	}
	final := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Request:    &http.Request{Method: http.MethodGet, URL: finalURL, Response: hop},
	}
	entries := harEntriesOf(t, &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com/start", Method: http.MethodGet},
		Response:  &navigation.Response{Resp: final, Body: `{"a":1}`},
	})
	require.Len(t, entries, 2, "the hop and the page the chain ended on")
	require.Equal(t, http.StatusFound, entries[0].Response.Status)
	require.Equal(t, "text/plain", entries[0].Response.Content.MimeType, "the hop's own content type")
	require.Empty(t, entries[0].Response.Content.Text, "the final page's body is not the hop's")
	require.Equal(t, -1, entries[0].Response.Content.Size, "a body that was not read is unknown")
	require.Equal(t, -1, entries[0].Response.BodySize)
}

// A chain can come back to the URL it started from, and the entry names the
// first request made, not the later one that happens to share its URL.
func TestHAREntryAnswersWithTheFirstRequestToThatURL(t *testing.T) {
	startURL, _ := url.Parse("http://example.com/start")
	finalURL, _ := url.Parse("http://example.com/final")
	first := &http.Response{
		StatusCode: http.StatusSeeOther,
		Header:     http.Header{"Location": []string{"/start"}},
		Request:    &http.Request{Method: http.MethodPost, URL: startURL},
	}
	second := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"/final"}},
		Request:    &http.Request{Method: http.MethodGet, URL: startURL, Response: first},
	}
	final := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Request:    &http.Request{Method: http.MethodGet, URL: finalURL, Response: second},
	}
	entries := harEntriesOf(t, &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com/start", Method: http.MethodPost, Body: "user=katana"},
		Response:  &navigation.Response{Resp: final},
	})
	require.Len(t, entries, 2, "the hop and the page the chain ended on")
	require.Equal(t, http.MethodPost, entries[0].Request.Method, "the first request to that URL, not the later GET")
	require.Equal(t, http.StatusSeeOther, entries[0].Response.Status, "the answer to the first request")
	require.Equal(t, "/start", entries[0].Response.RedirectURL)
}

// The seed is recorded as it was typed, and Go escapes it on the request it
// sends, so the hop is matched on the serialized form: a raw unicode seed
// still answers with its own redirect rather than with the final page.
func TestHAREntryMatchesAHopOfARawUnicodeSeed(t *testing.T) {
	seed := "http://example.com/café"
	seedURL, err := url.Parse(seed)
	require.NoError(t, err)
	finalURL, _ := url.Parse("http://example.com/final")
	hop := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"/final"}},
		Request:    &http.Request{Method: http.MethodGet, URL: seedURL},
	}
	final := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Request:    &http.Request{Method: http.MethodGet, URL: finalURL, Response: hop},
	}
	entries := harEntriesOf(t, &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: seed, Method: http.MethodGet},
		Response:  &navigation.Response{Resp: final, Body: `{"a":1}`},
	})
	require.Len(t, entries, 2, "the hop and the page the chain ended on")
	require.Equal(t, seed, entries[0].Request.URL, "the entry keeps the spelling that was recorded")
	require.Equal(t, http.StatusFound, entries[0].Response.Status, "the seed's own redirect, not the final page")
	require.Equal(t, "/final", entries[0].Response.RedirectURL)
}

// The page a chain ended on is carried by the entry of its own when the engine
// reports one, before or after the chain's entry, and is not written twice.
func TestHARWriterWritesAChainsFinalPageOnce(t *testing.T) {
	startURL, _ := url.Parse("http://example.com/start")
	finalURL, _ := url.Parse("http://example.com/final")
	hop := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"/final"}},
		Request:    &http.Request{Method: http.MethodGet, URL: startURL},
	}
	final := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Request:    &http.Request{Method: http.MethodGet, URL: finalURL, Response: hop},
	}
	chain := &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com/start", Method: http.MethodGet},
		Response:  &navigation.Response{Resp: final, Body: "page"},
	}
	target := &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com/final", Method: http.MethodGet},
		Response:  &navigation.Response{Resp: final, Body: "page"},
	}
	for name, results := range map[string][]*Result{
		"target after":  {chain, target},
		"target before": {target, chain},
		"no target":     {chain},
	} {
		t.Run(name, func(t *testing.T) {
			outFile := filepath.Join(t.TempDir(), "out.har")
			writer, err := New(Options{
				HARFile:            outFile,
				ExtensionValidator: extensions.NewValidator(nil, nil, true),
				FieldConfig:        writeFieldConfig(t),
			})
			require.NoError(t, err)
			for _, result := range results {
				require.NoError(t, writer.Write(result))
			}
			require.NoError(t, writer.Close())
			data, err := os.ReadFile(outFile)
			require.NoError(t, err)
			var har struct {
				Log struct {
					Entries []struct {
						Request struct {
							URL string `json:"url"`
						} `json:"request"`
						Response struct {
							Status  int `json:"status"`
							Content struct {
								Text string `json:"text"`
							} `json:"content"`
						} `json:"response"`
					} `json:"entries"`
				} `json:"log"`
			}
			require.NoError(t, json.Unmarshal(data, &har))
			finals, starts := 0, 0
			for _, e := range har.Log.Entries {
				switch e.Request.URL {
				case "http://example.com/final":
					finals++
					require.Equal(t, http.StatusOK, e.Response.Status)
					require.Equal(t, "page", e.Response.Content.Text)
				case "http://example.com/start":
					starts++
					require.Equal(t, http.StatusFound, e.Response.Status)
				}
			}
			require.Equal(t, 1, finals, "the page is in the file once")
			require.Equal(t, 1, starts)
		})
	}
}

// A chain that comes back to the URL it started from and ends there, as a
// cookie check does, answers with the final page: it is the one that was read,
// and no other entry carries it.
func TestHAREntryKeepsTheFinalPageOfAChainThatEndsOnTheURL(t *testing.T) {
	startURL, _ := url.Parse("http://example.com/start")
	loginURL, _ := url.Parse("http://example.com/login")
	first := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"/login"}},
		Request:    &http.Request{Method: http.MethodGet, URL: startURL},
	}
	second := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"/start"}},
		Request:    &http.Request{Method: http.MethodGet, URL: loginURL, Response: first},
	}
	final := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Request:    &http.Request{Method: http.MethodGet, URL: startURL, Response: second},
	}
	entries := harEntriesOf(t, &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com/start", Method: http.MethodGet},
		Response:  &navigation.Response{Resp: final, Body: "<html>page</html>"},
	})
	require.Len(t, entries, 1)
	require.Equal(t, http.StatusOK, entries[0].Response.Status, "the page the chain ended on")
	require.Empty(t, entries[0].Response.RedirectURL)
	require.Equal(t, "text/html", entries[0].Response.Content.MimeType)
	require.Equal(t, "<html>page</html>", entries[0].Response.Content.Text)
	require.Equal(t, len("<html>page</html>"), entries[0].Response.BodySize)
}

func harChainFixture(body string) (chain, target *Result) {
	startURL, _ := url.Parse("http://example.com/start")
	finalURL, _ := url.Parse("http://example.com/final")
	hop := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"/final"}},
		Request:    &http.Request{Method: http.MethodGet, URL: startURL},
	}
	final := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Request:    &http.Request{Method: http.MethodGet, URL: finalURL, Response: hop},
	}
	chain = &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com/start", Method: http.MethodGet},
		Response:  &navigation.Response{Resp: final, Body: "page"},
	}
	target = &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com/final", Method: http.MethodGet},
		Response:  &navigation.Response{Resp: final, Body: body},
	}
	return chain, target
}

// A page the engine reports with another body is another page: the entry the
// chain wrote is not the one the engine reports, so both stay.
func TestHARWriterKeepsAReportedPageWithAnotherBody(t *testing.T) {
	chain, target := harChainFixture("another page")
	outFile := filepath.Join(t.TempDir(), "out.har")
	writer, err := New(Options{
		HARFile:            outFile,
		ExtensionValidator: extensions.NewValidator(nil, nil, true),
		FieldConfig:        writeFieldConfig(t),
	})
	require.NoError(t, err)
	require.NoError(t, writer.Write(chain))
	require.NoError(t, writer.Write(target))
	require.NoError(t, writer.Close())
	data, err := os.ReadFile(outFile)
	require.NoError(t, err)
	var har struct {
		Log struct {
			Entries []struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
				Response struct {
					Content struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	require.NoError(t, json.Unmarshal(data, &har))
	var texts []string
	for _, e := range har.Log.Entries {
		if e.Request.URL == "http://example.com/final" {
			texts = append(texts, e.Response.Content.Text)
		}
	}
	require.Equal(t, []string{"page", "another page"}, texts)
}

// The page a chain ended on is written with the chain's entry, so closing the
// file adds no entry and nothing is held back.
func TestHARWriterHoldsNothingToWriteAtClose(t *testing.T) {
	chain, _ := harChainFixture("page")
	file, err := os.Create(filepath.Join(t.TempDir(), "out.har"))
	require.NoError(t, err)
	writer, err := newHARWriterFromHandle(file, false)
	require.NoError(t, err)
	require.NoError(t, writer.Write(chain))
	require.Equal(t, 2, writer.entries, "the hop and the page it ended on are written at once")
	require.NoError(t, writer.Close())
	require.Equal(t, 2, writer.entries, "closing writes no entry")
}

func harChainTo(path string) *Result {
	startURL, _ := url.Parse("http://example.com" + path)
	finalURL, _ := url.Parse("http://example.com/final")
	hop := &http.Response{
		StatusCode: http.StatusFound,
		Header:     http.Header{"Location": []string{"/final"}},
		Request:    &http.Request{Method: http.MethodGet, URL: startURL},
	}
	final := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Request:    &http.Request{Method: http.MethodGet, URL: finalURL, Response: hop},
	}
	return &Result{
		Timestamp: time.Now(),
		Request:   &navigation.Request{URL: "http://example.com" + path, Method: http.MethodGet},
		Response:  &navigation.Response{Resp: final, Body: "page"},
	}
}

func newTestHARWriter(t *testing.T) *harWriter {
	t.Helper()
	file, err := os.Create(filepath.Join(t.TempDir(), "out.har"))
	require.NoError(t, err)
	writer, err := newHARWriterFromHandle(file, false)
	require.NoError(t, err)
	return writer
}

// The engine's report of a page a chain wrote is skipped, and the page stays
// written: a second chain that ends on it does not write it again.
func TestHARWriterWritesAPageOnceForTwoChains(t *testing.T) {
	_, target := harChainFixture("page")
	writer := newTestHARWriter(t)
	require.NoError(t, writer.Write(harChainTo("/a")))
	require.NoError(t, writer.Write(target))
	require.NoError(t, writer.Write(harChainTo("/b")))
	require.Equal(t, 3, writer.entries, "/a, /b and /final once")
	require.NoError(t, writer.Close())
}

// A report that carries a request body has form data the chain's entry lacks,
// so it is written.
func TestHARWriterKeepsAReportedPageWithARequestBody(t *testing.T) {
	_, target := harChainFixture("page")
	target.Request.Method = http.MethodPost
	target.Request.Body = "user=katana"
	writer := newTestHARWriter(t)
	require.NoError(t, writer.Write(harChainTo("/a")))
	require.NoError(t, writer.Write(target))
	require.Equal(t, 3, writer.entries, "the chain, the page it wrote and the report with a body")
	require.NoError(t, writer.Close())
}
