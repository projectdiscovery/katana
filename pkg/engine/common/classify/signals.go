package classify

import (
	"net/http"
	"strings"
)

// challengeHeaders name the bot protection that answered, by header. They are
// set on the interstitial whatever status it carries, which is why they are
// read before the status.
var challengeHeaders = []struct {
	header string
	value  string
	name   string
}{
	{"Cf-Mitigated", "challenge", "Cloudflare challenge"},
	{"X-Datadome", "", "DataDome"},
	{"X-Px-Blocked", "", "PerimeterX"},
	{"X-Iinfo", "", "Imperva Incapsula"},
	{"X-Sucuri-Blocked-Reason", "", "Sucuri"},
}

// challengeBodyMarkers name the bot protection whose interstitial this body is.
// A challenge served with a 200 status is indistinguishable from a page by its
// status alone, so the markers are the only evidence there is.
var challengeBodyMarkers = []struct {
	marker string
	name   string
}{
	{"cf_chl_opt", "Cloudflare challenge"},
	{"cf-chl-widget", "Cloudflare challenge"},
	{"_cf_chl_", "Cloudflare challenge"},
	{"checking your browser before accessing", "Cloudflare challenge"},
	{"enable javascript and cookies to continue", "Cloudflare challenge"},
	{"attention required! | cloudflare", "Cloudflare challenge"},
	{"captcha-delivery.com", "DataDome"},
	{"geo.captcha-delivery.com", "DataDome"},
	{"px-captcha", "PerimeterX"},
	{"_incapsula_resource", "Imperva Incapsula"},
	{"incapsula incident id", "Imperva Incapsula"},
	{"ddos-guard", "DDoS-Guard"},
	{"sucuri website firewall", "Sucuri"},
	{"request unsuccessful. incapsula", "Imperva Incapsula"},
}

// errorBodyMarkers are the templates application frameworks and servers answer
// an error with. They are matched against the body because a framework can
// answer with a 200 and still send its error page.
var errorBodyMarkers = []struct {
	marker string
	name   string
}{
	{"internal server error", "Internal Server Error"},
	{"server error in '/' application", "ASP.NET error page"},
	{"whitelabel error page", "Spring error page"},
	{"traceback (most recent call last)", "Python traceback"},
	{"goroutine 1 [running]", "Go panic"},
	{"java.lang.nullpointerexception", "Java stack trace"},
	{"fatal error: uncaught", "PHP fatal error"},
	{"http error 500", "HTTP 500 page"},
	{"this page isn’t working", "browser error page"},
	{"this page isn't working", "browser error page"},
	{"the requested url was not found on this server", "web server 404"},
	{"object not found!", "Apache 404"},
}

// notFoundPhrases are the titles and headings an error document is served
// with. Only the title and the first heading are read: a phrase in the middle
// of a real page's text is the page talking about a 404, not being one.
var notFoundPhrases = []string{
	"404",
	"not found",
	"page not found",
	"file not found",
	"page cannot be found",
	"page could not be found",
	"page you requested",
	"page you are looking for",
	"page you're looking for",
	"does not exist",
	"doesn't exist",
	"no longer available",
	"nothing was found",
	"nothing here",
	"no such page",
	"no results found",
	"error 404",
}

// loginPhrases are the titles and headings a sign-in page is served with.
var loginPhrases = []string{
	"sign in",
	"signin",
	"log in",
	"login",
	"log on",
	"authenticate",
	"authentication required",
	"session expired",
	"please sign in",
}

// challengeProtection returns the bot protection that answered in, or "" when
// the response is not an interstitial.
func challengeProtection(in Input, body string) string {
	if in.Header != nil {
		header := make(http.Header, len(in.Header))
		for name, values := range in.Header {
			header[http.CanonicalHeaderKey(name)] = values
		}
		for _, entry := range challengeHeaders {
			value := header.Get(entry.header)
			if value == "" {
				continue
			}
			if entry.value != "" && !strings.EqualFold(value, entry.value) {
				continue
			}
			return entry.name
		}
		if strings.HasPrefix(header.Get("Server"), "AkamaiGHost") {
			return "Akamai"
		}
	}
	lower := strings.ToLower(body)
	for _, entry := range challengeBodyMarkers {
		if strings.Contains(lower, entry.marker) {
			return entry.name
		}
	}
	return ""
}

// notFoundPhrase returns the phrase in the page's title or first heading that
// names it as an error document, or "".
func notFoundPhrase(body string) string {
	return phraseInHeading(body, notFoundPhrases)
}

// errorPhrase returns the error template marker the body carries, or "".
func errorPhrase(body string) string {
	lower := strings.ToLower(body)
	for _, entry := range errorBodyMarkers {
		if strings.Contains(lower, entry.marker) {
			return entry.name
		}
	}
	return ""
}

// phraseInHeading returns the first phrase that appears in the document's
// title or its first h1.
func phraseInHeading(body string, phrases []string) string {
	headings := []string{
		strings.ToLower(elementText(body, "title")),
		strings.ToLower(elementText(body, "h1")),
	}
	for _, heading := range headings {
		if heading == "" {
			continue
		}
		for _, phrase := range phrases {
			if strings.Contains(heading, phrase) {
				return phrase
			}
		}
	}
	return ""
}

// loginWall reports whether the body carries a sign-in form: a password input
// together with a title, heading or form action that names signing in. A
// password field on its own is an account page, not a wall.
func loginWall(body string) bool {
	if !hasPasswordInput(body) {
		return false
	}
	if phraseInHeading(body, loginPhrases) != "" {
		return true
	}
	lower := strings.ToLower(body)
	for _, phrase := range loginPhrases {
		if strings.Contains(lower, `action="`+phrase) || strings.Contains(lower, "action='/"+phrase) || strings.Contains(lower, `action="/`+phrase) {
			return true
		}
	}
	return strings.Contains(lower, `type="password"`) && strings.Contains(lower, "csrf")
}

// hasPasswordInput reports whether the body carries a password field.
func hasPasswordInput(body string) bool {
	lower := strings.ToLower(body)
	for _, form := range []string{`type="password"`, `type='password'`, `type=password`} {
		if strings.Contains(lower, form) {
			return true
		}
	}
	return false
}

// elementText returns the text of the first element with the given tag name,
// up to a bounded length. It reads the raw markup rather than a parsed
// document so the classifier works the same on the engines that have a
// document and the ones that only have the body.
func elementText(body, tag string) string {
	const maxHeading = 512
	lower := strings.ToLower(body)
	open := strings.Index(lower, "<"+tag)
	if open < 0 {
		return ""
	}
	start := strings.IndexByte(lower[open:], '>')
	if start < 0 {
		return ""
	}
	start += open + 1
	end := strings.Index(lower[start:], "</"+tag)
	if end < 0 {
		return ""
	}
	text := body[start : start+end]
	if len(text) > maxHeading {
		text = text[:maxHeading]
	}
	return strings.TrimSpace(text)
}
