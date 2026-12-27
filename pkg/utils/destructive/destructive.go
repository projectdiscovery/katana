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
	`loschen`, `loeschen`, `stornieren`, `kundigen`, `abmelden`,
	// French
	`supprimer`, `effacer`, `annuler`, `resilier`, `deconnecter`, `deconnexion`,
	// Spanish
	`eliminar`, `borrar`, `cancelar`, `anular`, `cerrar sesion`, `salir`,
	// Portuguese
	`excluir`, `apagar`, `encerrar sessao`,
	// Italian
	`eliminare`, `elimina`, `cancellare`, `cancella`, `annullare`, `disconnettersi`, `disconnetti`, `esci`,
	// Dutch
	`verwijderen`, `annuleren`, `opzeggen`, `uitloggen`,
	// Polish
	`usun`, `usunac`, `skasowac`, `skasuj`, `anulowac`, `wyloguj`,
	// Turkish
	`kaldir`, `iptal`, `cikis`,
	// Russian
	`удалить`, `стереть`, `отменить`, `выйти`, `отписаться`,
}

// translatedLabelWords are the same actions as labelWords in those languages.
// They name a payment or a removal, which a url path may carry as prose, so
// they judge a label and an identifier but not the path of a link.
var translatedLabelWords = []string{
	`kaufen`, `bezahlen`, `abbrechen`, `kundigen`, `entfernen`,
	`acheter`, `payer`,
	`comprar`, `pagar`, `remover`,
	`acquistare`, `acquista`, `pagare`, `paga`,
	`kopen`, `betalen`,
	`kupic`, `kup`, `zaplacic`, `zaplac`,
	`satin al`,
	`купить`, `оплатить`,
}

// diacriticWords are the words whose diacritic carries their meaning, so they
// are matched before the folding: Turkish "öde" (pay) is not the English word
// "ode", and folding one onto the other would skip every "Ode to Joy" control.
var diacriticWords = []string{
	`öde`, `ödeme`,
}

// unfoldedActionWords are short action words whose folded form is a word of
// another language, so they are matched on the text as written: Turkish "şair"
// (poet) folds to Portuguese "sair" (log out), and Polish "sił" (forces) folds
// to Turkish "sil" (delete).
var unfoldedActionWords = []string{
	`sair`, `sil`,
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
	"n": {}, "f": {},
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
	// A script written without spaces has no separator around a word of another
	// script, so a change of script counts as a boundary too: "Delete账户" is
	// the delete control of a page whose chrome is in Chinese.
	boundary := `[^\p{L}\p{N}_]|[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}\p{Thai}\p{Lao}\p{Khmer}\p{Myanmar}]|\x{30FC}`
	return regexp.MustCompile(`(?:^|` + boundary + `)(?:` + strings.Join(words, `|`) + `)(?:` + boundary + `|$)`)
}

var (
	// actionPattern matches the words of an irreversible action wherever they
	// appear, in a label, an identifier or the path of a url.
	actionPattern = wordsPattern(actionWords, translatedActionWords)
	// words matches labels, ids and names.
	words = wordsPattern(actionWords, translatedActionWords, labelWords, translatedLabelWords)
	// pathWords matches the path of a url.
	pathWords = actionPattern
	// diacriticPattern matches the words whose diacritic carries the meaning.
	// They name a payment, so they judge a label the way the label words do.
	diacriticPattern = wordsPattern(diacriticWords)
	// unfoldedActionPattern matches the action words that are only the action
	// as written, before the folding.
	unfoldedActionPattern = wordsPattern(unfoldedActionWords)
	// wholeLabelPattern matches a parameter name that is the payment or removal
	// it names, so a name that only carries the word inside it stays a filter.
	wholeLabelPattern = regexp.MustCompile(`^(?:` + strings.Join(append(append(append([]string{}, labelWords...), translatedLabelWords...), diacriticWords...), `|`) + `)$`)
	// wholeActionPattern matches a parameter name that is the action itself. A
	// name that carries the word inside it, such as "send_date" or
	// "post_logout_redirect_uri", is what the parameter filters on, the same
	// way a name outside actionParams is.
	wholeActionPattern = regexp.MustCompile(`^(?:` + strings.Join(append(append([]string{}, actionWords...), translatedActionWords...), `|`) + `)$`)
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
	if isASCII(s) {
		// nothing to compose, fold or join: one lower-casing pass is the whole
		// of what normalize does to an ASCII label
		ascii := normalizeASCII(s, false)
		return words.MatchString(ascii) || unfoldedActionPattern.MatchString(ascii)
	}
	unfolded := normalizeUnfolded(s, false)
	if diacriticPattern.MatchString(unfolded) || unfoldedActionPattern.MatchString(unfolded) {
		return true
	}
	if words.MatchString(normalize(s, false)) {
		return true
	}
	// a status label says what happened to a thing, not what a control does:
	// 已删除 is "deleted", 未删除 is "not deleted", 削除済み is "already deleted"
	if hasJoinedWord(s, joinedActionWords, joinedLabelWords) {
		return hasUnmarkedWord(s, joinedActionWords, joinedLabelWords)
	}
	return false
}

// hasUnmarkedWord reports whether a word of the groups stands in s without a
// status marker touching it: 已 or 未 right before it, 済 right after it.
// 删除已选 is still a delete, the marker is not beside the word.
func hasUnmarkedWord(s string, groups ...[]string) bool {
	for _, group := range groups {
		for _, word := range group {
			for i := 0; i < len(s); {
				j := strings.Index(s[i:], word)
				if j < 0 {
					break
				}
				start, end := i+j, i+j+len(word)
				before, after := s[:start], s[end:]
				if !strings.HasSuffix(before, "已") && !strings.HasSuffix(before, "未") && !strings.HasPrefix(after, "済") {
					return true
				}
				i = end
			}
		}
	}
	return false
}

// Identifier reports whether an identifier, such as an id, a name or a url
// path, names a destructive action.
func Identifier(s string) bool {
	if s == "" {
		return false
	}
	if isASCII(s) {
		ascii := normalizeASCII(s, true)
		return words.MatchString(ascii) || unfoldedActionPattern.MatchString(ascii)
	}
	unfolded := normalizeUnfolded(s, true)
	if diacriticPattern.MatchString(unfolded) || unfoldedActionPattern.MatchString(unfolded) {
		return true
	}
	return words.MatchString(normalize(s, true)) || hasJoinedWord(s, joinedActionWords, joinedLabelWords)
}

// splitTarget splits a target into the path, the query and the fragment the
// rules read apart. A value url.Parse rejects, such as one carrying a broken
// escape, is split the same way rather than read whole as a path: its query
// is a query there too, and a word inside it says nothing about the path.
func splitTarget(raw string) (path, query, fragment string) {
	if u, err := url.Parse(raw); err == nil {
		return u.Path, u.RawQuery, u.Fragment
	}
	rest := raw
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		fragment = rest[i+1:]
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		query = rest[i+1:]
		rest = rest[:i]
	}
	// the url did not parse, but its path may still be escaped: an escaped
	// action word is the action it names, as it is when the url does parse
	if decoded, err := url.PathUnescape(rest); err == nil {
		rest = decoded
	}
	return rest, query, fragment
}

// URL reports whether a link or form target names a destructive action, such
// as /logout, /account/delete or /admin?action=delete.
func URL(raw string) bool {
	if raw == "" {
		return false
	}
	path, query, fragment := splitTarget(raw)
	if pathWords.MatchString(normalize(path, true)) || unfoldedActionPattern.MatchString(normalizeUnfolded(path, true)) ||
		hasJoinedWord(path, joinedActionWords) {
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
	path, _, _ := splitTarget(raw)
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
		name, value, hasValue := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(name)
		if err != nil {
			name = strings.ReplaceAll(name, "+", " ")
		}
		if decoded, decodeErr := url.QueryUnescape(value); decodeErr == nil {
			value = decoded
		} else {
			// an undecodable value is still the value it was written as: an
			// empty one would read as the action switched on
			value = strings.ReplaceAll(value, "+", " ")
		}
		foldedName := normalize(name, true)
		// a parameter named after an irreversible action runs it, unless its
		// value says the action is off
		if wholeActionPattern.MatchString(foldedName) || unfoldedActionPattern.MatchString(normalizeUnfolded(name, true)) ||
			hasJoinedWord(name, joinedActionWords) {
			if _, off := falseValues[strings.ToLower(strings.TrimSpace(value))]; !off {
				return true
			}
			continue
		}
		// a parameter named after a payment or a removal is a field of an
		// ordinary listing until its value says the action is on
		if wholeLabelPattern.MatchString(foldedName) || hasJoinedWord(name, joinedLabelWords) ||
			wholeLabelPattern.MatchString(normalizeUnfolded(name, true)) {
			// "?pay" names the payment, and "?checkout=" is the empty filter of
			// a search form: a value that is there and empty is not the action
			trimmed := strings.ToLower(strings.TrimSpace(value))
			if _, on := trueValues[trimmed]; on && (!hasValue || trimmed != "") {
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
	if isASCII(value) {
		return words.MatchString(normalizeASCII(value, true))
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
	if routed {
		if queryNamesAction(query) {
			return true
		}
	} else if i := strings.IndexByte(fragment, '='); i >= 0 {
		// parameters without a route query: the part before the first one is
		// still the route the page resolves client side. A parameter whose value
		// says the action is off is a field of a listing, but the route it hangs
		// off is not a field, and a route that names an action is destructive
		// whatever the parameters say.
		if queryNamesAction(fragment) {
			return true
		}
		route = fragment[:i]
	}
	// a route starts at the root of the page, as a hash router writes it: a bare
	// word fragment is an anchor in the document, not a path the page resolves
	if route != "" && !strings.HasPrefix(route, "/") && !strings.HasPrefix(route, "!") {
		return false
	}
	return pathWords.MatchString(normalize(route, true)) || hasJoinedWord(route, joinedActionWords)
}

// hasJoinedWord reports whether s carries one of the words of a script that is
// written without spaces between them. A boundary rule cannot find them, so
// they are matched as substrings.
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

// isASCII reports whether s holds only ASCII bytes, which need no composing
// and no folding: the fast path of a guard that runs on every element of every
// page.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// normalizeASCII is normalize for an ASCII string: lower-case, the separators
// as spaces, and the camelCase split. Runs of spaces are left as they are,
// since a match does not depend on them and collapsing them costs another pass
// over the string.
func normalizeASCII(s string, camel bool) string {
	b := make([]byte, 0, len(s)+8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' ||
			c == '_' || c == '-' || c == '.' || c == '/':
			b = appendSpace(b)
		case c >= 'A' && c <= 'Z':
			// a lower-case letter followed by an upper-case one starts a word
			if camel && i > 0 && s[i-1] >= 'a' && s[i-1] <= 'z' {
				b = appendSpace(b)
			}
			b = append(b, c+('a'-'A'))
		default:
			b = append(b, c)
		}
	}
	return string(b)
}

// appendSpace writes one space, and none when the string already ends with one
// or is still empty: normalize collapses runs of spaces and drops the ones
// around the string, and a phrase in the tables expects exactly one.
func appendSpace(b []byte) []byte {
	if len(b) == 0 || b[len(b)-1] == ' ' {
		return b
	}
	return append(b, ' ')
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
