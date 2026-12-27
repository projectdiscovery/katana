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

	"golang.org/x/text/unicode/norm"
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
	`verwijderen`, `annuleren`, `opzeggen`, `uitloggen`,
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
	`satin al`,
	`купить`, `оплатить`,
}

// shortActionWords are the action words a page also writes as prose: a Turkish
// policy page carries "iptal" in a compound, so the word names the action only
// where a path segment is the word itself.
var shortActionWords = []string{
	`iptal`, `cikis`, `sil`,
}

// proseSuffixes are the words that turn a joined-script label into a document
// about the action rather than the action: 购买指南 is a buying guide.
var proseSuffixes = []string{
	`指南`, `说明`, `説明`, `政策`, `条款`, `規約`,
}

// diacriticWords are the words whose diacritic carries their meaning, so they
// are matched before the folding: Turkish "öde" (pay) is not the English word
// "ode", and folding one onto the other would skip every "Ode to Joy" control.
var diacriticWords = []string{
	`öde`, `ödeme`,
}

// joinedActionWords are the words of an irreversible action in a script
// written without spaces between them, where a boundary rule has nothing to
// match: 删除账户 is "delete account" with no separator before or after the verb.
// They are matched as substrings.
var joinedActionWords = []string{
	`删除`, `刪除`, `注销`, `註銷`, `退会`, `削除`,
}

// joinedLabelWords are the same for the payment and removal words, which a url
// path may carry as prose, so they judge a label and not the path of a link.
var joinedLabelWords = []string{
	`取消`, `购买`, `購買`, `支払`,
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

// trueValues are the parameter values that switch a label-only action on. A
// payment or removal name is also a field of an ordinary listing, so
// "?pay=monthly" and "?transfer=bank" filter the listing and only "?pay=1"
// asks for the payment.
var trueValues = map[string]struct{}{
	"": {}, "1": {}, "true": {}, "yes": {}, "on": {}, "y": {}, "t": {},
}

func wordsPattern(groups ...[]string) *regexp.Regexp {
	var words []string
	for _, group := range groups {
		words = append(words, group...)
	}
	// a script written without spaces has no separator around a word of another
	// script, so a change of script counts as a boundary too: "Delete账户" is the
	// delete control of a page whose chrome is in Chinese
	boundary := `[^\p{L}\p{N}_]|[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}\p{Thai}\p{Lao}\p{Khmer}\p{Myanmar}]|\x{30FC}`
	return regexp.MustCompile(`(?:^|` + boundary + `)(?:` + strings.Join(words, `|`) + `)(?:` + boundary + `|$)`)
}

var (
	// actionPattern matches the words of an irreversible action wherever they
	// appear, in a label, an identifier or the path of a url.
	actionPattern = wordsPattern(actionWords, translatedActionWords)
	// labelPattern matches the words that also name an ordinary path or filter.
	labelPattern = wordsPattern(labelWords, translatedLabelWords)
	// words matches labels, ids and names.
	words = wordsPattern(actionWords, translatedActionWords, labelWords, translatedLabelWords)
	// pathWords matches the path of a url. The short words are left out: a path
	// carries prose, and they name the action only where a segment is the word
	// itself, which hasShortActionSegment reads.
	pathWords = wordsPattern(actionWords, withoutShortActionWords(translatedActionWords))
	// diacriticPattern matches the words whose diacritic carries the meaning.
	diacriticPattern = wordsPattern(diacriticWords)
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
	if diacriticPattern.MatchString(normalizeUnfolded(s, false)) {
		return true
	}
	if words.MatchString(normalize(s, false)) || hasJoinedWord(s, joinedActionWords) {
		return true
	}
	// a label that names the action as part of a document about it is prose:
	// 购买指南 is a buying guide, 取消订单 is the order the button cancels
	if hasJoinedWord(s, joinedLabelWords) {
		return !hasProseSuffix(s)
	}
	return false
}

// Identifier reports whether an identifier, such as an id, a name or a url
// path, names a destructive action.
func Identifier(s string) bool {
	if s == "" {
		return false
	}
	if diacriticPattern.MatchString(normalizeUnfolded(s, true)) {
		return true
	}
	return words.MatchString(normalize(s, true)) || hasJoinedWord(s, joinedActionWords, joinedLabelWords)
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
		// the fragment stays escaped until its route and its query are apart:
		// an encoded "&" in a search value is not a parameter separator
		fragment = u.EscapedFragment()
	}
	if pathWords.MatchString(normalize(path, true)) || hasJoinedWord(path, joinedActionWords) ||
		hasShortActionSegment(path) {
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
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		} else {
			// an undecodable name is still the name it was written as: an empty
			// one would read as the action switched on
			name = strings.ReplaceAll(name, "+", " ")
		}
		if decoded, err := url.QueryUnescape(value); err == nil {
			value = decoded
		} else {
			value = strings.ReplaceAll(value, "+", " ")
		}
		foldedName := normalize(name, true)
		// a parameter named after an irreversible action runs it, unless its
		// value says the action is off
		if actionPattern.MatchString(foldedName) || hasJoinedWord(name, joinedActionWords) {
			if _, off := falseValues[strings.ToLower(strings.TrimSpace(value))]; !off {
				return true
			}
			continue
		}
		// a parameter named after a payment or a removal is a field of an
		// ordinary listing until its value says the action is on
		if labelPattern.MatchString(foldedName) || hasJoinedWord(name, joinedLabelWords) ||
			diacriticPattern.MatchString(normalizeUnfolded(name, true)) {
			if _, on := trueValues[strings.ToLower(strings.TrimSpace(value))]; on {
				return true
			}
			continue
		}
		if _, isAction := actionParams[strings.ReplaceAll(foldedName, " ", "")]; !isAction {
			continue
		}
		// the value names the action: read it as a label, so that
		// "cancel-subscription" and "deleteAccount" are both read whole
		if valueNamesAction(value) {
			return true
		}
	}
	return false
}

// valueNamesAction reports whether the value of an action-selecting parameter
// names a destructive action, such as "delete" in ?action=delete.
func valueNamesAction(value string) bool {
	if value == "" {
		return false
	}
	if diacriticPattern.MatchString(normalizeUnfolded(value, true)) {
		return true
	}
	if hasJoinedWord(value, joinedActionWords, joinedLabelWords) {
		return true
	}
	return words.MatchString(normalize(value, true))
}

// fragmentNamesAction reports whether a fragment names a destructive action,
// either as a route the page resolves client side (#/account/delete) or as the
// parameters of one (#action=delete). A route carries its own query
// (#/users?action=delete), which is read apart from the route: the whole
// fragment is not a query, and a parameter of the route says nothing about the
// route itself.
func fragmentNamesAction(fragment string) bool {
	if fragment == "" {
		return false
	}
	route, query, routed := strings.Cut(fragment, "?")
	// the route is a path, so it is decoded the way a path is; the query is
	// decoded by the parameter reader, one parameter at a time
	if decoded, err := url.PathUnescape(route); err == nil {
		route = decoded
	}
	if routed {
		if queryNamesAction(query) {
			return true
		}
	} else if strings.Contains(fragment, "=") {
		return queryNamesAction(fragment)
	}
	// a route starts at the root of the page: a bare word fragment is an anchor
	// in the document, not a path the page resolves
	if route != "" && !strings.HasPrefix(route, "/") {
		return false
	}
	return pathWords.MatchString(normalize(route, true)) || hasJoinedWord(route, joinedActionWords) ||
		hasShortActionSegment(route)
}

// hasJoinedWord reports whether s carries one of the words of a script that is
// written without spaces between them. A boundary rule cannot find them, so
// they are matched as substrings.
// withoutShortActionWords returns the words that are not the short ones a page
// also writes as prose.
func withoutShortActionWords(words []string) []string {
	kept := make([]string, 0, len(words))
	for _, word := range words {
		short := false
		for _, skip := range shortActionWords {
			if word == skip {
				short = true
				break
			}
		}
		if !short {
			kept = append(kept, word)
		}
	}
	return kept
}

// hasShortActionSegment reports whether one segment of a path is a short action
// word: /users/sil/42 deletes a user, /iptal-politikasi is a policy page.
func hasShortActionSegment(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		for _, word := range shortActionWords {
			if strings.EqualFold(segment, word) {
				return true
			}
		}
	}
	return false
}

// hasProseSuffix reports whether a joined-script label ends in a word that makes
// it a document about the action rather than the action.
func hasProseSuffix(s string) bool {
	for _, suffix := range proseSuffixes {
		if strings.HasSuffix(s, suffix) {
			return true
		}
	}
	return false
}

func hasJoinedWord(s string, groups ...[]string) bool {
	for _, group := range groups {
		for _, word := range group {
			if strings.Contains(s, word) {
				return true
			}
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
	return normalizeRunes(s, camel, true)
}

// normalizeUnfolded is normalize without the folding, for the words whose
// diacritic carries their meaning. Both forms are composed first, so a label
// written with a combining mark matches the same word written with a
// precomposed letter.
func normalizeUnfolded(s string, camel bool) string {
	return normalizeRunes(s, camel, false)
}

func normalizeRunes(s string, camel, fold bool) string {
	// a page may carry a letter and its diacritic as two runes; the tables are
	// written with the composed letter
	s = norm.NFC.String(s)
	var b strings.Builder
	var prev rune
	for _, r := range s {
		switch {
		case r == '_' || r == '-' || r == '.' || r == '/':
			b.WriteRune(' ')
		case camel && unicode.IsUpper(r) && unicode.IsLower(prev):
			b.WriteRune(' ')
			b.WriteRune(foldRune(r, fold))
		default:
			b.WriteRune(foldRune(r, fold))
		}
		prev = r
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func foldRune(r rune, fold bool) rune {
	if fold {
		return lower(r)
	}
	return unicode.ToLower(r)
}
