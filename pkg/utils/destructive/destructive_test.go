package destructive

import "testing"

func TestLabel(t *testing.T) {
	tests := []struct {
		label string
		want  bool
	}{
		// the words the gate was written for
		{"Delete account", true},
		{"Delete", true},
		{"Remove from cart", true},
		{"Pay now", true},
		{"Buy now", true},
		{"Place order", true},
		{"Log out", true},
		{"Sign out", true},
		{"Send message", true},
		{"Cancel subscription", true},
		{"Close account", true},
		// a word that contains another word is not that word
		{"Deleted items", false},
		{"Underwater basket weaving", false},
		{"PayPal", false},
		{"Sign up", false},
		{"Save changes", false},
		{"Continue shopping", false},
		// the same actions in the languages the logout pattern covers
		{"Konto löschen", true},
		{"LÖSCHEN", true},
		{"Supprimer le compte", true},
		{"Se déconnecter", true},
		{"Eliminar cuenta", true},
		{"Cerrar sesión", true},
		{"Excluir conta", true},
		{"Eliminare account", true},
		{"Account verwijderen", true},
		{"Usuń konto", true},
		{"Hesabı sil", true},
		{"Удалить аккаунт", true},
		{"Satın al", true},
		{"Pagar ahora", true},
		// a script written without spaces carries the verb inside the text
		{"删除账户", true},
		{"アカウント削除", true},
		// a word of one script next to a word of another: the change of script
		// is the boundary, since neither side has a separator
		{"Delete账户", true},
		{"账户Delete", true},
		{"Удалить账号", true},
		// a diacritic that carries the meaning, and a letter written with a
		// combining mark instead of a precomposed one
		{"Öde", true},
		{"Ödeme", true},
		{"lo\u0308schen", true},
		{"O\u0308de", true},
		// the English word the Turkish one folds onto is not an action
		{"Ode to Joy", false},
		{"Ode", false},
		// a phrase in the tables expects one space between its words, so the
		// ASCII path collapses the run the way normalize does
		{"Cancel  subscription", true},
		{"Delete\taccount", true},
		{"Delete  account", true},
		// ordinary words of those languages are not actions
		{"Speichern", false},
		// "wissen" is Dutch for erase and German for knowledge
		{"Wissen", false},
		{"Enregistrer", false},
		{"Guardar cambios", false},
		{"Salvar", false},
		{"Opslaan", false},
		{"Zapisz", false},
		{"Kaydet", false},
		{"Сохранить", false},
		{"保存", false},
	}
	for _, test := range tests {
		if got := Label(test.label); got != test.want {
			t.Errorf("Label(%q) = %v, want %v", test.label, got, test.want)
		}
	}
}

func TestIdentifier(t *testing.T) {
	tests := []struct {
		identifier string
		want       bool
	}{
		{"btnDeleteUser", true},
		{"delete-account", true},
		{"account_delete", true},
		{"btnLöschen", true},
		{"supprimerCompte", true},
		{"save-changes", false},
		{"btnSubmit", false},
		{"btn  Delete", true},
		{"paypal-button", false},
	}
	for _, test := range tests {
		if got := Identifier(test.identifier); got != test.want {
			t.Errorf("Identifier(%q) = %v, want %v", test.identifier, got, test.want)
		}
	}
}

func TestURL(t *testing.T) {
	tests := []struct {
		url  string
		want bool
	}{
		// the path
		{"/logout", true},
		{"/account/delete", true},
		{"https://example.com/user/delete/5", true},
		{"/blog/transfer-learning-guide", false},
		{"/pay-per-click", false},
		// the query names the action
		{"/admin?action=delete&id=5", true},
		{"/users?op=destroy", true},
		{"/orders?action=cancel-order", true},
		{"/account?operation=deleteAccount", true},
		{"/posts?do=delete", true},
		{"/cart?action=remove&item=3", true},
		{"/users?delete=1", true},
		{"/users?delete", true},
		{"/users?remove=true", true},
		// the query carries the word as a filter, not as the action
		{"/search?q=delete+account", false},
		{"/search?query=how+to+delete+my+account", false},
		{"/users?delete=0", false},
		{"/users?delete=false", false},
		{"/logs?action=view", false},
		// the fragment names the action, as a route or as parameters
		{"/app#/account/delete", true},
		{"/app#action=delete", true},
		{"/app#/settings/profile", false},
		// a route carries its own query, which is read apart from the route
		{"/app#/users?action=delete", true},
		{"/app#/account/delete?id=0", true},
		{"/app#/settings?tab=profile", false},
		// a payment or removal name is also a listing field
		{"/plans?pay=monthly", false},
		{"/transactions?transfer=bank", false},
		{"/cart?remove=true", true},
		{"/cart?remove=1", true},
		{"/cart?remove=5", false},
		// a payment word in a path is prose; only an action word is read there
		{"/guide/购买", false},
		{"/guide/删除", true},
		// the words of a script written without spaces are read in a parameter
		// name too, each under the rule of its own group
		{"/users?删除=1", true},
		{"/users?删除=0", false},
		{"/shop?购买=1", true},
		{"/shop?购买=monthly", false},
		{"/app#/users?删除=1", true},
		// a target the url parser rejects is still split into path and query
		{"/search?q=delete+account#%zz", false},
		{"/account/delete#%zz", true},
		{"/admin?action=delete#%zz", true},
	}
	for _, test := range tests {
		if got := URL(test.url); got != test.want {
			t.Errorf("URL(%q) = %v, want %v", test.url, got, test.want)
		}
	}
}

func TestTarget(t *testing.T) {
	tests := []struct {
		target string
		want   bool
	}{
		{"/payments/purchase", true},
		{"/checkout", true},
		{"/place_order", true},
		{"/confirm-payment", true},
		{"/admin?action=delete", true},
		{"/shop?购买=1", true},
		{"/shop?购买=0", false},
		{"/shop?购买=monthly", false},
		{"/blog/transfer-learning-guide", false},
		{"/search?q=purchase", false},
		{"/newsletter/subscribe", false},
	}
	for _, test := range tests {
		if got := Target(test.target); got != test.want {
			t.Errorf("Target(%q) = %v, want %v", test.target, got, test.want)
		}
	}
}

// A label of one language must not be read through the words of another: the
// gate is asked about every control of every page the crawl reaches.
func TestNoCrossLanguageMatch(t *testing.T) {
	labels := []string{
		"Guardar", "Sauvegarder", "Speichern", "Opslaan", "Zapisz", "Kaydet",
		"Сохранить", "保存", "Enregistrer", "Salva",
	}
	for _, label := range labels {
		if Label(label) {
			t.Errorf("Label(%q) = true, want false", label)
		}
	}
}

func TestNormalize(t *testing.T) {
	tests := []struct {
		in    string
		camel bool
		want  string
	}{
		{"Delete Account", false, "delete account"},
		{"btnDeleteUser", true, "btn delete user"},
		{"btnDeleteUser", false, "btndeleteuser"},
		{"account_delete", true, "account delete"},
		{"Kündigen", false, "kundigen"},
		{"Usuń", false, "usun"},
		{"Hesabı", false, "hesabi"},
	}
	for _, test := range tests {
		if got := normalize(test.in, test.camel); got != test.want {
			t.Errorf("normalize(%q, %v) = %q, want %q", test.in, test.camel, got, test.want)
		}
	}
}

// The unfolded form keeps the diacritic that the folded one drops.
func TestNormalizeUnfolded(t *testing.T) {
	if got := normalizeUnfolded("O\u0308de", false); got != "öde" {
		t.Errorf("normalizeUnfolded(NFD Öde) = %q, want %q", got, "öde")
	}
	if got := normalizeUnfolded("Löschen", false); got != "löschen" {
		t.Errorf("normalizeUnfolded(Löschen) = %q, want %q", got, "löschen")
	}
}

// The guard runs on the label and the attributes of every element of every
// page the headless engine opens, so the ASCII path is the one that matters.
func BenchmarkLabel(b *testing.B) {
	labels := []string{
		"Save changes", "Add to cart", "Continue", "Sign in", "Delete account",
		"btnSubmitOrder", "product-card-title", "Next", "Previous page", "Download report",
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		for _, label := range labels {
			_ = Label(label)
		}
	}
}

// A hash route that carries parameters without a route query still has a route,
// and a route that names an action is destructive whatever its parameters say.
func TestURLHashRouteWithParameters(t *testing.T) {
	tests := []struct {
		url  string
		want bool
	}{
		{"#/logout=no", true},
		{"#/logout=0", true},
		{"#/account/delete=false", true},
		{"#/users/42=no", false},
	}
	for _, test := range tests {
		if got := URL(test.url); got != test.want {
			t.Errorf("URL(%q) = %v, want %v", test.url, got, test.want)
		}
	}
}

// The words a page in another language uses for a logout and for a delete are
// the same actions, including the spelling that writes the umlaut as "oe".
func TestTranslatedLogoutAndDeleteWords(t *testing.T) {
	for _, label := range []string{"Déconnexion", "Déconnecter"} {
		if !Label(label) {
			t.Errorf("Label(%q) = false, want the French logout control", label)
		}
	}
	for _, target := range []string{"/konto/loeschen", "/konto/löschen"} {
		if !URL(target) {
			t.Errorf("URL(%q) = false, want the German delete link", target)
		}
	}
	if !Identifier("btn-loeschen") {
		t.Error("Identifier(\"btn-loeschen\") = false, want the German delete control")
	}
}

// A removal word that a page also uses as prose is read as a label, the same
// way the English "remove" is: /tools/background-remover is an article.
func TestTranslatedRemovalWordsAreNotPathActions(t *testing.T) {
	for _, target := range []string{
		"/tools/background-remover",
		"/docs/remover-duplicados-em-sql",
		"/ratgeber/flecken-entfernen",
	} {
		if URL(target) {
			t.Errorf("URL(%q) = true, want an ordinary path", target)
		}
	}
	// the same words still name the action on a control
	for _, label := range []string{"Entfernen", "Remover"} {
		if !Label(label) {
			t.Errorf("Label(%q) = false, want the removal control", label)
		}
	}
}

// A parameter whose name carries an action word inside it is what the
// parameter filters on, not the action: only a name that is the action runs it.
func TestAParameterNameThatOnlyCarriesAnActionWord(t *testing.T) {
	for _, target := range []string{
		"/reports?send_date=2024-05-01",
		"/login?post_logout_redirect_uri=%2Fhome",
	} {
		if URL(target) {
			t.Errorf("URL(%q) = true, want a listing filter", target)
		}
	}
	// the name that is the action still runs it
	for _, target := range []string{"/users?delete=1", "/users?delete", "/users?cancel_order=1"} {
		if !URL(target) {
			t.Errorf("URL(%q) = false, want the action the name is", target)
		}
	}
}

// An escaped action word in a url that does not parse is still the action: the
// path is decoded on the fallback the same way url.Parse decodes it.
func TestAnEscapedActionWordInAUrlThatDoesNotParse(t *testing.T) {
	if !URL("/%64elete#%zz") {
		t.Error("URL(\"/%64elete#%zz\") = false, want the delete it spells")
	}
	if URL("/search?q=delete+account#%zz") {
		t.Error("URL(\"/search?q=delete+account#%zz\") = true, want a search")
	}
}

// The Turkish words for pay are payment names, so a parameter that carries one
// is a listing field until its value turns the payment on.
func TestTheDiacriticPaymentNameIsAListingField(t *testing.T) {
	if URL("/x?öde=monthly") {
		t.Error("URL(\"/x?öde=monthly\") = true, want a listing field")
	}
	if !URL("/x?öde=1") {
		t.Error("URL(\"/x?öde=1\") = false, want the payment the value asks for")
	}
	if !Label("Ödeme yap") {
		t.Error("Label(\"Ödeme yap\") = false, want the payment control")
	}
}

// A value that cannot be decoded is still the value it was written as: it does
// not become the empty value that switches a listing field on.
func TestAnUndecodableValueIsNotTheEmptyValue(t *testing.T) {
	if URL("/shop?购买=monthly%zz") {
		t.Error("URL(\"/shop?购买=monthly%zz\") = true, want a listing field")
	}
	// the same fallback keeps the value that names the action: a value dropped
	// to empty would read as switched on here and off in the listing above
	if !URL("/admin?action=delete%zz") {
		t.Error("URL(\"/admin?action=delete%zz\") = false, want the delete the value names")
	}
}

// A fragment that names a section of the page is an anchor, not a route: only
// the forms a hash router writes are read as one.
func TestAFragmentThatNamesASection(t *testing.T) {
	if URL("/docs/api/users#delete-a-user") {
		t.Error("URL(\"/docs/api/users#delete-a-user\") = true, want an anchor in a guide")
	}
	if !URL("/app#/account/delete") {
		t.Error("URL(\"/app#/account/delete\") = false, want the client-side route")
	}
}

// A parameter that is there and empty is the empty filter of a search form, not
// the payment it names: "?checkout=" filters, "?checkout" asks for it.
func TestAnEmptyFilterIsNotTheAction(t *testing.T) {
	if URL("/search?checkin=&checkout=&guests=2") {
		t.Error("URL(\"/search?checkin=&checkout=&guests=2\") = true, want a search form")
	}
	for _, target := range []string{"/plans?pay", "/plans?pay=1"} {
		if !URL(target) {
			t.Errorf("URL(%q) = false, want the payment", target)
		}
	}
}

// The short forms of a switched-off flag are the flag off, the way "no" and
// "false" are.
func TestTheShortFalseForms(t *testing.T) {
	for _, target := range []string{"/users?delete=n", "/users?delete=f", "/users?delete=no"} {
		if URL(target) {
			t.Errorf("URL(%q) = true, want the action switched off", target)
		}
	}
}

// A script written without spaces next to a Latin word is a boundary, the same
// way a Chinese or Japanese letter is: ユーザーDelete is a delete control.
func TestAScriptWithoutSpacesBesideALatinWord(t *testing.T) {
	for _, label := range []string{"ユーザーDelete", "Deleteบัญชี", "Delete账户"} {
		if !Label(label) {
			t.Errorf("Label(%q) = false, want the delete control", label)
		}
	}
}

// A fold that changes a word's language is not a match: Turkish "şair" (poet)
// folds to Portuguese "sair" (log out), and Polish "sił" (forces) folds to
// Turkish "sil" (delete), so those words are read as written.
func TestAFoldThatChangesTheLanguage(t *testing.T) {
	for _, s := range []string{"Şair", "Mapa sił", "/şair/nazim-hikmet"} {
		if s[0] == '/' {
			if URL(s) {
				t.Errorf("URL(%q) = true, want an ordinary page", s)
			}
			continue
		}
		if Label(s) {
			t.Errorf("Label(%q) = true, want ordinary text", s)
		}
	}
	// the words themselves are still the actions they are
	for _, s := range []string{"Sair", "Sil"} {
		if !Label(s) {
			t.Errorf("Label(%q) = false, want the control", s)
		}
	}
}

// A payment or removal word carried inside a longer parameter name is what the
// parameter filters on, the same way an action word inside one is.
func TestAPaymentWordInsideALongerParameterName(t *testing.T) {
	for _, target := range []string{"/transactions?transfer_type=1", "/plans?pay=monthly", "/reports?send_date=1"} {
		if URL(target) {
			t.Errorf("URL(%q) = true, want a listing filter", target)
		}
	}
	for _, target := range []string{"/plans?pay=1", "/plans?transfer=1"} {
		if !URL(target) {
			t.Errorf("URL(%q) = false, want the payment", target)
		}
	}
}

// The imperative a button carries is the verb the page uses for the action, in
// the same languages the crawler already recognises.
func TestTheImperativeButtonForms(t *testing.T) {
	for _, label := range []string{"Elimina account", "Cancella", "Disconnetti", "Skasuj konto", "Acquista ora", "Paga ora", "Kup teraz", "Zapłać"} {
		if !Label(label) {
			t.Errorf("Label(%q) = false, want the control", label)
		}
	}
}

// A status label says what happened to a thing, not what a control does: a
// "Deleted" or "Cancelled" tab is a view of the past, not a delete button.
func TestAStatusLabelIsNotAControl(t *testing.T) {
	for _, label := range []string{"已删除", "已取消订单", "削除済みアイテム"} {
		if Label(label) {
			t.Errorf("Label(%q) = true, want a status tab", label)
		}
	}
	// a marker that does not touch the word is not a status
	for _, label := range []string{"删除已选", "删除未读", "未使用を削除"} {
		if !Label(label) {
			t.Errorf("Label(%q) = false, want the control", label)
		}
	}
	for _, label := range []string{"未删除", "削除済み"} {
		if Label(label) {
			t.Errorf("Label(%q) = true, want a status tab", label)
		}
	}
	// the same words without the marker are the controls they are
	for _, label := range []string{"删除", "取消", "削除"} {
		if !Label(label) {
			t.Errorf("Label(%q) = false, want the control", label)
		}
	}
}
