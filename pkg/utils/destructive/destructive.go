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

// translatedActionWords are the same irreversible actions in the languages the
// crawler already recognises a logout control in (see the headless logout
// pattern), so a page in one of them is not left unguarded. They are folded:
// normalize strips the diacritics before matching, so "löschen" is written
// "loschen" here.
var translatedActionWords = []string{
	// German
	`loschen`, `entfernen`, `stornieren`, `kundigen`, `abmelden`,
	// French
	`supprimer`, `effacer`, `annuler`, `resilier`, `deconnecter`,
	// Spanish
	`eliminar`, `borrar`, `cancelar`, `anular`, `cerrar sesion`, `salir`,
	// Portuguese
	`excluir`, `apagar`, `remover`, `encerrar sessao`, `sair`,
	// Italian
	`eliminare`, `cancellare`, `annullare`, `disconnettersi`, `esci`,
	// Dutch
	`verwijderen`, `wissen`, `annuleren`, `opzeggen`, `uitloggen`,
	// Polish
	`usun`, `usunac`, `skasowac`, `anulowac`, `wyloguj`,
	// Turkish
	`kaldir`, `iptal`, `cikis`, `sil`,
	// Russian
	`удалить`, `стереть`, `отменить`, `выйти`, `отписаться`,
}

// translatedLabelWords are the same actions as labelWords in those languages.
// They name a payment or a removal, which a url path may carry as prose, so
// they judge a label and an identifier but not the path of a link.
var translatedLabelWords = []string{
	`kaufen`, `bezahlen`, `abbrechen`, `kundigen`,
	`acheter`, `payer`,
	`comprar`, `pagar`,
	`acquistare`, `pagare`,
	`kopen`, `betalen`,
	`kupic`, `zaplacic`,
	`satin al`, `ode`,
	`купить`, `оплатить`,
}

// joinedWords are the words of a script written without spaces between them,
// where a boundary rule has nothing to match: 删除账户 is "delete account" with
// no separator before or after the verb. They are matched as substrings.
var joinedWords = []string{
	`删除`, `刪除`, `注销`, `註銷`, `退会`, `削除`, `取消`, `购买`, `購買`, `支払`,
}

// actionParams are the parameter names that select which action a request
// runs, so that "?action=delete" and "?op=cancel-order" are read as the action
// they name. A name that is not one of these carries the word of whatever it
// filters on, and "?q=delete+account" is a search for the words, not a delete.
var actionParams = map[string]struct{}{
	"act": {}, "action": {}, "actions": {}, "actionname": {},
	"cmd": {}, "command": {}, "commandname": {},
	"do": {}, "event": {}, "fn": {}, "func": {}, "function": {},
	"method": {}, "op": {}, "operation": {}, "operationname": {},
	"submit": {}, "task": {},
}

// falseValues are the parameter values that switch an action off. A parameter
// named after the action, such as "?delete=0", is a filter on it then, not the
// action itself.
var falseValues = map[string]struct{}{
	"0": {}, "false": {}, "no": {}, "off": {}, "none": {}, "null": {},
}

func wordsPattern(groups ...[]string) *regexp.Regexp {
	var words []string
	for _, group := range groups {
		words = append(words, group...)
	}
	return regexp.MustCompile(`(?:^|[^\p{L}\p{N}_])(?:` + strings.Join(words, `|`) + `)(?:[^\p{L}\p{N}_]|$)`)
}

var (
	// words matches labels, ids and names.
	words = wordsPattern(actionWords, translatedActionWords, labelWords, translatedLabelWords)
	// pathWords matches the path of a url.
	pathWords = wordsPattern(actionWords, translatedActionWords)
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
	if s == "" {
		return false
	}
	normalized := normalize(s, false)
	return words.MatchString(normalized) || hasJoinedWord(normalized)
}

// Identifier reports whether an identifier, such as an id, a name or a url
// path, names a destructive action.
func Identifier(s string) bool {
	if s == "" {
		return false
	}
	normalized := normalize(s, true)
	return words.MatchString(normalized) || hasJoinedWord(normalized)
}

// URL reports whether a link or form target names a destructive action, such
// as /logout, /account/delete or /admin?action=delete.
func URL(raw string) bool {
	if raw == "" {
		return false
	}
	path := raw
	query := ""
	fragment := ""
	if u, err := url.Parse(raw); err == nil {
		path = u.Path
		query = u.RawQuery
		fragment = u.Fragment
	}
	if pathWords.MatchString(normalize(path, true)) || hasJoinedWord(path) {
		return true
	}
	return queryNamesAction(query) || fragmentNamesAction(fragment)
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

// queryNamesAction reports whether a query string names a destructive action,
// either in a parameter named after the action (?delete=1, ?delete) or as the
// value of a parameter that selects the action (?action=delete). A parameter
// that carries the word as a filter on something else is left alone.
func queryNamesAction(query string) bool {
	if query == "" {
		return false
	}
	for _, pair := range strings.Split(query, "&") {
		if pair == "" {
			continue
		}
		name, value, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(name)
		if err != nil {
			name = strings.ReplaceAll(name, "+", " ")
		}
		value, err = url.QueryUnescape(value)
		if err != nil {
			value = strings.ReplaceAll(value, "+", " ")
		}
		name = normalize(name, true)
		// a parameter named after the action runs it, unless its value says
		// the action is off
		if words.MatchString(name) || hasJoinedWord(name) {
			if _, off := falseValues[strings.ToLower(strings.TrimSpace(value))]; !off {
				return true
			}
		}
		if _, isAction := actionParams[strings.ReplaceAll(name, " ", "")]; !isAction {
			continue
		}
		// the value names the action: read it as a label, so that
		// "cancel-subscription" and "deleteAccount" are both read whole
		normalizedValue := normalize(value, true)
		if words.MatchString(normalizedValue) || hasJoinedWord(normalizedValue) {
			return true
		}
	}
	return false
}

// fragmentNamesAction reports whether a fragment names a destructive action,
// either as a route the page resolves client side (#/account/delete) or as the
// parameters of one (#action=delete).
func fragmentNamesAction(fragment string) bool {
	if fragment == "" {
		return false
	}
	if strings.Contains(fragment, "=") {
		return queryNamesAction(fragment)
	}
	return pathWords.MatchString(normalize(fragment, true)) || hasJoinedWord(fragment)
}

// hasJoinedWord reports whether s carries one of the words of a script that is
// written without spaces between them. A boundary rule cannot find them, so
// they are matched as substrings.
func hasJoinedWord(s string) bool {
	for _, word := range joinedWords {
		if strings.Contains(s, word) {
			return true
		}
	}
	return false
}

// foldings maps the letters of the Latin alphabets the word lists are written
// for onto the letter normalize leaves, so that a table entry is written
// without diacritics and still matches the page.
var foldings = map[rune]rune{
	'à': 'a', 'á': 'a', 'â': 'a', 'ã': 'a', 'ä': 'a', 'å': 'a', 'ā': 'a', 'ă': 'a', 'ą': 'a',
	'ç': 'c', 'ć': 'c', 'č': 'c', 'ĉ': 'c', 'ċ': 'c',
	'ď': 'd', 'đ': 'd',
	'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e', 'ē': 'e', 'ĕ': 'e', 'ė': 'e', 'ę': 'e', 'ě': 'e',
	'ĝ': 'g', 'ğ': 'g', 'ġ': 'g', 'ģ': 'g',
	'ĥ': 'h', 'ħ': 'h',
	'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i', 'ĩ': 'i', 'ī': 'i', 'ĭ': 'i', 'į': 'i', 'ı': 'i',
	'ĵ': 'j',
	'ķ': 'k',
	'ĺ': 'l', 'ļ': 'l', 'ľ': 'l', 'ł': 'l',
	'ñ': 'n', 'ń': 'n', 'ņ': 'n', 'ň': 'n',
	'ò': 'o', 'ó': 'o', 'ô': 'o', 'õ': 'o', 'ö': 'o', 'ø': 'o', 'ō': 'o', 'ŏ': 'o', 'ő': 'o',
	'ŕ': 'r', 'ŗ': 'r', 'ř': 'r',
	'ś': 's', 'ŝ': 's', 'ş': 's', 'š': 's',
	'ţ': 't', 'ť': 't', 'ŧ': 't',
	'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u', 'ũ': 'u', 'ū': 'u', 'ŭ': 'u', 'ů': 'u', 'ű': 'u', 'ų': 'u',
	'ŵ': 'w',
	'ý': 'y', 'ÿ': 'y', 'ŷ': 'y',
	'ź': 'z', 'ż': 'z', 'ž': 'z',
	'æ': 'a', 'œ': 'o', 'ß': 's',
}

// lower lower-cases r and folds the diacritic it carries, if any.
func lower(r rune) rune {
	lowered := unicode.ToLower(r)
	if folded, ok := foldings[lowered]; ok {
		return folded
	}
	return lowered
}

// normalize lower-cases s, folds the diacritics of the Latin alphabets, and
// turns separators such as "_", "-" and "." into spaces. With camel set it also
// splits camelCase, so the identifier "btnDeleteUser" reads as "btn delete
// user"; a display label such as "PayPal" must not be split, or it reads as
// "pay pal".
func normalize(s string, camel bool) string {
	var b strings.Builder
	var prev rune
	for _, r := range s {
		switch {
		case r == '_' || r == '-' || r == '.' || r == '/':
			b.WriteRune(' ')
		case camel && unicode.IsUpper(r) && unicode.IsLower(prev):
			b.WriteRune(' ')
			b.WriteRune(lower(r))
		default:
			b.WriteRune(lower(r))
		}
		prev = r
	}
	return strings.Join(strings.Fields(b.String()), " ")
}
