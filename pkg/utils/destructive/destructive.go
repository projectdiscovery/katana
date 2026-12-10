// Package destructive names the actions a crawler must not trigger by itself.
// The same words judge the label of a control, an element's identifiers, the
// path of a link and the target of a form, so that every engine reaches the
// same verdict on the same target.
package destructive

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// actionWords are the words of actions that change state irreversibly or leave
// the session whatever they are found in: deleting, cancelling, logging out and
// sending messages. A crawler that clicks every control must not trigger them.
var actionWords = []string{
	`delete`, `deletes`, `destroy`, `erase`, `wipe`, `purge`,
	`deactivate`, `terminate`, `revoke`, `unsubscribe`,
	`cancel (?:my |the |your )?(?:subscription|order|account|membership|booking|plan)`,
	`close (?:my |the |your )?account`,
	`log ?out`, `log ?off`, `sign ?out`, `sign ?off`,
	`send`,
}

// labelWords are words that name a destructive action as the label of a control
// but also appear in ordinary url paths, such as /blog/transfer-learning-guide
// or /pay-per-click, so the path of a url is not checked for them.
var labelWords = []string{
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
	// words matches labels, ids and names.
	words = wordsPattern(actionWords, labelWords)
	// pathWords matches the path of a url.
	pathWords = wordsPattern(actionWords)
)

// targetSegments are path segments that, as a whole, name a payment or purchase
// action. They are checked in the target of a form, which is posted to an
// endpoint (/payments/purchase), and not in a link, whose path may be prose
// (/blog/transfer-learning-guide, which no segment equals).
// The names are stored normalized, the same way a path segment is normalized
// before the lookup, so /place-order, /place_order and /placeOrder all name the
// same action.
var targetSegments = normalizedSegments(
	"pay", "payment", "payments", "purchase", "purchases",
	"checkout", "buy", "buy-now", "pay-now", "place-order",
	"transfer", "transfers", "withdraw", "withdrawal", "withdrawals",
	"donate", "donation", "donations", "remove",
	"confirm-order", "confirm-payment", "confirm-purchase",
)

func normalizedSegments(names ...string) map[string]struct{} {
	segments := make(map[string]struct{}, len(names))
	for _, name := range names {
		segments[normalize(name, true)] = struct{}{}
	}
	return segments
}

// isTargetSegment reports whether a whole path segment names a payment or
// purchase action. Both normalizations are tried: splitting camelCase reads
// "placeOrder" as "place order", and the plain form keeps a word with an
// internal capital, such as "checkOut", that the split would break into two
// words the table does not hold.
func isTargetSegment(segment string) bool {
	if _, ok := targetSegments[normalize(segment, true)]; ok {
		return true
	}
	_, ok := targetSegments[normalize(segment, false)]
	return ok
}

// Label reports whether a display label, such as the text of a button, names a
// destructive action.
func Label(s string) bool {
	return s != "" && words.MatchString(normalize(s, false))
}

// Identifier reports whether an identifier, such as an id, a name or a url
// path, names a destructive action.
func Identifier(s string) bool {
	return s != "" && words.MatchString(normalize(s, true))
}

// URL reports whether the path of a link or form target names a destructive
// action, such as /logout or /account/delete.
func URL(raw string) bool {
	if raw == "" {
		return false
	}
	path := raw
	if u, err := url.Parse(raw); err == nil {
		path = u.Path
	}
	return pathWords.MatchString(normalize(path, true))
}

// Target reports whether a form posts to a destructive action: a path that URL
// flags, or one with a segment that names a payment or purchase.
func Target(raw string) bool {
	if raw == "" {
		return false
	}
	if URL(raw) {
		return true
	}
	path := raw
	if u, err := url.Parse(raw); err == nil {
		path = u.Path
	}
	// the segment keeps its case here: normalize lower-cases it and splits
	// camelCase, which lowercasing the path first would lose
	for _, segment := range strings.Split(path, "/") {
		if dot := strings.LastIndex(segment, "."); dot > 0 {
			segment = segment[:dot]
		}
		if isTargetSegment(segment) {
			return true
		}
	}
	return false
}

// normalize lower-cases s and turns separators such as "_", "-" and "." into
// spaces. With camel set it also splits camelCase, so the identifier
// "btnDeleteUser" reads as "btn delete user"; a display label such as "PayPal"
// must not be split, or it reads as "pay pal".
func normalize(s string, camel bool) string {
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
