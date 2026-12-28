package classify

import (
	"net/http"
	"regexp"
	"strings"
)

// challengeHeaders name the bot protection that answered, by header. They are
// set on the interstitial whatever status it carries, which is why they are
// read before the status.
var challengeHeaders = []struct {
	header string
	value  string
	name   string
	// rejectedOnly marks a header the site sends on every response, not only on
	// the interstitial: DataDome and Imperva set theirs on ordinary pages too,
	// so it is evidence only when the status says the request was rejected.
	rejectedOnly bool
}{
	{"Cf-Mitigated", "challenge", "Cloudflare challenge", false},
	{"X-Datadome", "", "DataDome", true},
	{"X-Px-Blocked", "", "PerimeterX", false},
	{"X-Iinfo", "", "Imperva Incapsula", true},
	{"X-Sucuri-Blocked-Reason", "", "Sucuri", false},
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
func challengeProtection(in Input, body string, visibleWords func() int, document bool) string {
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
			if entry.rejectedOnly && !rejectedStatus(in.StatusCode) {
				continue
			}
			return entry.name
		}
		// Akamai serves ordinary pages with this Server header too, so it is
		// evidence only when the status says the request was rejected.
		if strings.HasPrefix(header.Get("Server"), "AkamaiGHost") && rejectedStatus(in.StatusCode) {
			return "Akamai"
		}
	}
	// A marker in the body is not enough on its own: a page that talks about
	// bot protection carries the same words. The interstitial is a page with
	// nothing else on it, so a marker counts when the request was rejected or
	// when the title or heading says the page is a check and the page is short:
	// an article titled "Security check" is still an article.
	if !document {
		return ""
	}
	lower := strings.ToLower(body)
	for _, entry := range challengeBodyMarkers {
		if !strings.Contains(lower, entry.marker) {
			continue
		}
		if rejectedStatus(in.StatusCode) || (phraseInHeading(body, challengePhrases) != "" && shortPage(visibleWords())) {
			return entry.name
		}
	}
	return ""
}

// challengePhrases are the titles and headings an interstitial is served with.
var challengePhrases = []string{
	"just a moment",
	"attention required",
	"checking your browser",
	"one more step",
	"verifying you are human",
	"are you a robot",
	"access denied",
	"security check",
}

// rejectedStatus reports whether a status is one a rejection is served with.
func rejectedStatus(status int) bool {
	switch status {
	case http.StatusForbidden, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return true
	}
	return false
}

// notFoundPhrase returns the phrase in the page's title or first heading that
// names it as an error document, or "".
func notFoundPhrase(body string) string {
	return phraseInHeading(body, notFoundPhrases)
}

// errorPhrase returns the error template marker the page's title or first
// heading carries, or "". The body is not read: a real page can quote an error
// message, and a tutorial about "Internal Server Error" is not one.
func errorPhrase(body string) string {
	for _, heading := range headings(body) {
		for _, entry := range errorBodyMarkers {
			if strings.Contains(heading, entry.marker) {
				return entry.name
			}
		}
	}
	return ""
}

// headings returns the document's title and first h1, lower cased.
func headings(body string) []string {
	return []string{elementText(body, "title"), elementText(body, "h1")}
}

// phraseInHeading returns the first phrase that appears in the document's
// title or its first h1.
func phraseInHeading(body string, phrases []string) string {
	for _, heading := range headings(body) {
		if heading == "" {
			continue
		}
		for _, phrase := range phrases {
			if containsPhrase(heading, phrase) {
				return phrase
			}
		}
	}
	return ""
}

// containsPhrase reports whether text carries phrase. A phrase made only of
// digits has to stand on its own: "Widget 4040" is a product, not a 404.
func containsPhrase(text, phrase string) bool {
	digits := true
	for _, r := range phrase {
		if r < '0' || r > '9' {
			digits = false
			break
		}
	}
	if !digits {
		return strings.Contains(text, phrase)
	}
	for offset := 0; ; {
		index := strings.Index(text[offset:], phrase)
		if index < 0 {
			return false
		}
		start := offset + index
		end := start + len(phrase)
		if (start == 0 || !isDigitByte(text[start-1])) && (end == len(text) || !isDigitByte(text[end])) {
			return true
		}
		offset = end
	}
}

func isDigitByte(b byte) bool {
	return b >= '0' && b <= '9'
}

// loginWall reports whether the page is a sign-in page: a form with a
// password field, on a page that says it is the wall. A password field on its
// own is an account page, not a wall, and a sign-in widget in the header of an
// ordinary page is a link to the wall rather than the wall: reading the whole
// page as one drops the forms the crawl came for, such as its search box.
func loginWall(body string) bool {
	if !hasPasswordInput(body) {
		return false
	}
	forms := pageForms(body)
	passwordForm, signInForm, others := false, false, 0
	for _, form := range forms {
		switch {
		case !form.hasPassword:
			others++
		case namesSignIn(form.action):
			passwordForm, signInForm = true, true
		default:
			passwordForm = true
			others++
		}
	}
	if len(forms) == 0 {
		// the markup carries a password field without a form around it, so
		// there is no action to read: the page's own words decide
		passwordForm = true
	}
	// The title or heading naming a sign-in is the page saying what it is,
	// whatever else it carries.
	if passwordForm && phraseInHeading(body, loginPhrases) != "" {
		return true
	}
	// Without that, the sign-in form has to be the page.
	return signInForm && others == 0
}

// formTag is one form of a page, read from the markup.
type formTag struct {
	action      string
	hasPassword bool
}

// actionAttr reads the action attribute of a form tag.
var actionAttr = regexp.MustCompile(`(?i)\baction\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))`)

// actionOf returns the action a form tag carries, or "".
func actionOf(tag string) string {
	match := actionAttr.FindStringSubmatch(tag)
	if match == nil {
		return ""
	}
	for _, group := range match[2:] {
		if group != "" {
			return group
		}
	}
	return ""
}

// pageForms returns the forms in body in the order they appear. The classifier
// has no document on the engines that only carry the body, so the forms are
// read from the markup.
func pageForms(body string) []formTag {
	var forms []formTag
	lower := lowerASCII(body)
	for offset := 0; ; {
		open := indexElement(lower, "<form", offset)
		if open < 0 {
			return forms
		}
		start := strings.IndexByte(lower[open:], '>')
		if start < 0 {
			return forms
		}
		start += open + 1
		end := indexElement(lower, "</form", start)
		if end < 0 {
			return forms
		}
		forms = append(forms, formTag{
			action:      actionOf(lower[open:start]),
			hasPassword: hasPasswordInput(lower[start:end]),
		})
		offset = end
	}
}

// namesSignIn reports whether a form action names signing in. The separators a
// path may carry are dropped first, so Rails' /users/sign_in is read the same
// as /login.
func namesSignIn(action string) bool {
	if action == "" {
		return false
	}
	normalized := strings.NewReplacer("_", "", "-", "", "%5f", "", "%2d", "").Replace(strings.ToLower(action))
	for _, word := range signInActions {
		if strings.Contains(normalized, word) {
			return true
		}
	}
	return false
}

// signInActions are the words a sign-in form's action carries.
var signInActions = []string{"signin", "login", "logon", "signon", "authenticate"}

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
	// the offsets come from the lower-cased copy and are applied to it: lower
	// casing can change a character's byte length, so an offset found there
	// does not index the original
	//
	// the tags inside the element are dropped before the text is read: a
	// heading whose link points at /p/404 is a heading about a page, not a
	// missing page, and its markup is not what a reader sees
	text := strings.Join(strings.Fields(stripTags(lower[start:start+end])), " ")
	if len(text) > maxHeading {
		text = text[:maxHeading]
	}
	return strings.TrimSpace(text)
}
