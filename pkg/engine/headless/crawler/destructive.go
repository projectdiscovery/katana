package crawler

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
)

// destructiveWords matches labels and URL path words of actions that change
// state irreversibly or leave the session: deleting, paying, cancelling and
// logging out. A crawler that clicks every control must not trigger them.
var destructiveWords = regexp.MustCompile(`\b(` + strings.Join([]string{
	`delete`, `deletes`, `remove`, `destroy`, `erase`, `wipe`, `purge`,
	`deactivate`, `terminate`, `revoke`, `unsubscribe`,
	`cancel (?:my |the |your )?(?:subscription|order|account|membership|booking|plan)`,
	`close (?:my |the |your )?account`,
	`log ?out`, `log ?off`, `sign ?out`, `sign ?off`,
	`pay`, `pay now`, `purchase`, `buy now`, `checkout`, `place order`,
	`confirm (?:the |your )?(?:order|purchase|payment)`,
	`transfer`, `withdraw`, `donate`,
}, `|`) + `)\b`)

// maxLabelLen keeps the text of large containers, which hold the words of the
// whole page, from being read as the label of a single control.
const maxLabelLen = 60

// normalizeLabel lower-cases s, splits camelCase and turns separators such as
// "_", "-" and "." into spaces so "btnDelete_user" reads as "btn delete user".
func normalizeLabel(s string) string {
	var b strings.Builder
	var prev rune
	for _, r := range s {
		switch {
		case r == '_' || r == '-' || r == '.' || r == '/':
			b.WriteRune(' ')
		case unicode.IsUpper(r) && unicode.IsLower(prev):
			b.WriteRune(' ')
			b.WriteRune(unicode.ToLower(r))
		default:
			b.WriteRune(unicode.ToLower(r))
		}
		prev = r
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func isDestructiveLabel(s string) bool {
	if s == "" {
		return false
	}
	return destructiveWords.MatchString(normalizeLabel(s))
}

// isDestructiveURL reports whether the path of a link or form target names a
// destructive action, such as /logout or /account/delete.
func isDestructiveURL(raw string) bool {
	if raw == "" {
		return false
	}
	path := raw
	if u, err := url.Parse(raw); err == nil {
		path = u.Path
	}
	return isDestructiveLabel(path)
}

// isDestructiveElement reports whether activating element looks irreversible.
func isDestructiveElement(e *types.HTMLElement) bool {
	if e == nil {
		return false
	}
	if text := strings.TrimSpace(e.TextContent); len(text) <= maxLabelLen && isDestructiveLabel(text) {
		return true
	}
	for _, label := range []string{e.Value, e.ID, e.Attributes["name"], e.Attributes["aria-label"], e.Attributes["title"], e.Attributes["alt"]} {
		if len(label) <= maxLabelLen && isDestructiveLabel(label) {
			return true
		}
	}
	return isDestructiveURL(e.Attributes["href"]) || isDestructiveURL(e.Attributes["formaction"])
}

// isDestructiveForm reports whether submitting form through submit looks
// irreversible, judged by the submit button and the form target.
func isDestructiveForm(form *types.HTMLForm, submit *types.HTMLElement) bool {
	if isDestructiveElement(submit) {
		return true
	}
	if form == nil {
		return false
	}
	return isDestructiveURL(form.Action)
}
