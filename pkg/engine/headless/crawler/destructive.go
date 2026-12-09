package crawler

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/rod"
)

// destructiveActionWords are the words of actions that change state
// irreversibly or leave the session whatever they are found in: deleting,
// cancelling, logging out and sending messages. A crawler that clicks every
// control must not trigger them.
var destructiveActionWords = []string{
	`delete`, `deletes`, `destroy`, `erase`, `wipe`, `purge`,
	`deactivate`, `terminate`, `revoke`, `unsubscribe`,
	`cancel (?:my |the |your )?(?:subscription|order|account|membership|booking|plan)`,
	`close (?:my |the |your )?account`,
	`log ?out`, `log ?off`, `sign ?out`, `sign ?off`,
	`send`,
}

// destructiveLabelWords are words that name a destructive action as the label
// of a control but also appear in ordinary url paths, such as
// /blog/transfer-learning-guide or /pay-per-click, so the path of a url is not
// checked for them.
var destructiveLabelWords = []string{
	`remove`,
	`pay`, `pay now`, `purchase`, `buy now`, `checkout`, `place order`,
	`confirm (?:the |your )?(?:order|purchase|payment)`,
	`transfer`, `withdraw`, `donate`,
}

func wordsPattern(groups ...[]string) *regexp.Regexp {
	var words []string
	for _, group := range groups {
		words = append(words, group...)
	}
	return regexp.MustCompile(`\b(` + strings.Join(words, `|`) + `)\b`)
}

var (
	// destructiveWords matches labels, ids and names.
	destructiveWords = wordsPattern(destructiveActionWords, destructiveLabelWords)
	// destructivePathWords matches the path of a url.
	destructivePathWords = wordsPattern(destructiveActionWords)
)

// destructiveTargetSegments are path segments that, as a whole, name a payment
// or purchase action. They are checked in the target of a form, which is posted
// to an endpoint (/payments/purchase), and not in a link, whose path may be
// prose (/blog/transfer-learning-guide, which no segment equals).
// The names are stored normalized, the same way a path segment is normalized
// before the lookup, so /place-order, /place_order and /placeOrder all name the
// same action.
var destructiveTargetSegments = normalizedSegments(
	"pay", "payment", "payments", "purchase", "purchases",
	"checkout", "buy", "buy-now", "pay-now", "place-order",
	"transfer", "transfers", "withdraw", "withdrawal", "withdrawals",
	"donate", "donation", "donations", "remove",
	"confirm-order", "confirm-payment", "confirm-purchase",
)

func normalizedSegments(names ...string) map[string]struct{} {
	segments := make(map[string]struct{}, len(names))
	for _, name := range names {
		segments[normalizeLabel(name, true)] = struct{}{}
	}
	return segments
}

// maxLabelLen keeps the text of large containers, which hold the words of the
// whole page, from being read as the label of a single control.
const maxLabelLen = 60

// normalizeLabel lower-cases s and turns separators such as "_", "-" and "."
// into spaces. With camel set it also splits camelCase, so the identifier
// "btnDeleteUser" reads as "btn delete user"; a display label such as "PayPal"
// must not be split, or it reads as "pay pal".
func normalizeLabel(s string, camel bool) string {
	var b strings.Builder
	var prev rune
	for _, r := range s {
		switch {
		case r == '_' || r == '-' || r == '.' || r == '/':
			b.WriteRune(' ')
		case camel && unicode.IsUpper(r) && unicode.IsLower(prev):
			b.WriteRune(' ')
			b.WriteRune(unicode.ToLower(r))
		default:
			b.WriteRune(unicode.ToLower(r))
		}
		prev = r
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// isDestructiveLabel reports whether a display label, such as the text of a
// button, names a destructive action.
func isDestructiveLabel(s string) bool {
	return s != "" && destructiveWords.MatchString(normalizeLabel(s, false))
}

// isDestructiveIdentifier reports whether an identifier, such as an id, a name
// or a url path, names a destructive action.
func isDestructiveIdentifier(s string) bool {
	return s != "" && destructiveWords.MatchString(normalizeLabel(s, true))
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
	return destructivePathWords.MatchString(normalizeLabel(path, true))
}

// isDestructiveTarget reports whether a form posts to a destructive action: a
// path that isDestructiveURL flags, or one with a segment that names a payment
// or purchase.
func isDestructiveTarget(raw string) bool {
	if raw == "" {
		return false
	}
	if isDestructiveURL(raw) {
		return true
	}
	path := raw
	if u, err := url.Parse(raw); err == nil {
		path = u.Path
	}
	// the segment keeps its case here: normalizeLabel lowercases it and splits
	// camelCase, which lowercasing the path first would lose
	for _, segment := range strings.Split(path, "/") {
		if dot := strings.LastIndex(segment, "."); dot > 0 {
			segment = segment[:dot]
		}
		if isDestructiveTargetSegment(segment) {
			return true
		}
	}
	return false
}

// isDestructiveTargetSegment reports whether a whole path segment names a
// payment or purchase action. Both normalizations are tried: splitting
// camelCase reads "placeOrder" as "place order", and the plain form keeps a
// word with an internal capital, such as "checkOut", that the split would
// break into two words the table does not hold.
func isDestructiveTargetSegment(segment string) bool {
	if _, ok := destructiveTargetSegments[normalizeLabel(segment, true)]; ok {
		return true
	}
	_, ok := destructiveTargetSegments[normalizeLabel(segment, false)]
	return ok
}

// isControl reports whether e is a control, whose whole text is its label. The
// text of any other element may be that of a large container, which holds the
// words of the whole page.
func isControl(e *types.HTMLElement) bool {
	switch strings.ToUpper(e.TagName) {
	case "BUTTON", "A", "INPUT", "SUMMARY":
		return true
	}
	return strings.EqualFold(e.Attributes["role"], "button")
}

// isDestructiveElement reports whether activating element looks irreversible.
func isDestructiveElement(e *types.HTMLElement) bool {
	if e == nil {
		return false
	}
	// A control states what it does however long its label is; only the text of
	// a container is cut short.
	if text := strings.TrimSpace(e.TextContent); (isControl(e) || len(text) <= maxLabelLen) && isDestructiveLabel(text) {
		return true
	}
	for _, label := range []string{e.Value, e.Attributes["aria-label"], e.Attributes["title"], e.Attributes["alt"]} {
		if isDestructiveLabel(label) {
			return true
		}
	}
	for _, identifier := range []string{e.ID, e.Attributes["name"]} {
		if isDestructiveIdentifier(identifier) {
			return true
		}
	}
	return isDestructiveURL(e.Attributes["href"]) || isDestructiveTarget(e.Attributes["formaction"])
}

// isDestructiveForm reports whether submitting form through submit looks
// irreversible, judged by the submit button and the target the browser submits
// to: the formaction of the button when it has one, else the action of the form.
func isDestructiveForm(form *types.HTMLForm, submit *types.HTMLElement) bool {
	if isDestructiveElement(submit) {
		return true
	}
	if submit != nil && submit.Attributes["formaction"] != "" {
		return false
	}
	if form == nil {
		return false
	}
	return isDestructiveTarget(form.Action)
}

// isDestructiveSubmitTarget reports whether the control el posts a form to a
// destructive action, as the browser resolves it: the formaction of the control,
// else the action of its form, against the page. A control without a form, or one that does not
// submit it, is not judged here. When the browser cannot say, the control is taken for
// destructive: the gate does not open on an error.
func isDestructiveSubmitTarget(el *rod.Element) bool {
	// formAction alone is the url of the page when the control has no
	// formaction, so the form action is read apart
	// the form action is read through the prototype getter: a control named
	// "action" inside the form shadows form.action
	target, err := el.Eval(`() => !this.form || !["submit", "image"].includes(this.type) ? "" : this.hasAttribute("formaction") ? this.formAction : Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action").get.call(this.form)`)
	if err != nil {
		return true
	}
	return isDestructiveTarget(target.Value.Str())
}
