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
		// a diacritic that carries the meaning, and a letter written with a
		// combining mark instead of a precomposed one
		{"Öde", true},
		{"Ödeme", true},
		{"lo\u0308schen", true},
		{"O\u0308de", true},
		// the English word the Turkish one folds onto is not an action
		{"Ode to Joy", false},
		{"Ode", false},
		// ordinary words of those languages are not actions
		{"Speichern", false},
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

// A value or a name that cannot be decoded keeps the text it was written as:
// an empty one reads as the action switched on in one direction and off in the
// other.
func TestAStrayPercentInAQueryKeepsTheTextItWasWrittenAs(t *testing.T) {
	if !URL("/admin?action=delete%") {
		t.Error("URL(\"/admin?action=delete%\") = false, want the delete the value names")
	}
	if URL("/plans?pay=50%") {
		t.Error("URL(\"/plans?pay=50%\") = true, want a listing field")
	}
}

// The Dutch word for erase is the German word for knowledge, so it names the
// action only where a control says so in context, not on its own.
func TestTheDutchEraseIsNotTheGermanKnowledge(t *testing.T) {
	for _, s := range []string{"Wissen"} {
		if Label(s) {
			t.Errorf("Label(%q) = true, want ordinary German text", s)
		}
	}
	if URL("/wissen/") || Target("/wissen/search") {
		t.Error("an ordinary German knowledge page was read as destructive")
	}
}

// A parameter named in a script without spaces names the action, the same way
// the query value of an action parameter does.
func TestAJoinedScriptParameterName(t *testing.T) {
	if !URL("/users?删除=1") {
		t.Error("URL(\"/users?删除=1\") = false, want the delete form")
	}
}

// A bare word fragment is an anchor in the document, not a route the page
// resolves, so it is not read as a path.
func TestABareWordFragmentIsAnAnchor(t *testing.T) {
	if URL("/guide#delete") {
		t.Error("URL(\"/guide#delete\") = true, want an anchor on a guide page")
	}
	if !URL("/app#/account/delete") {
		t.Error("URL(\"/app#/account/delete\") = false, want the client-side route")
	}
}

// The fragment is escaped until its route and its query are apart: an encoded
// "&" in a search value is not a parameter separator.
func TestAnEncodedFragmentQueryIsOneParameter(t *testing.T) {
	if URL("/app#/search?q=%26action%3Ddelete") {
		t.Error("URL(\"/app#/search?q=%26action%3Ddelete\") = true, want an ordinary search")
	}
	if !URL("/app#/users?action=delete") {
		t.Error("URL(\"/app#/users?action=delete\") = false, want the client-side route")
	}
}

// A script written without spaces beside a Latin word is a boundary, the way a
// Chinese letter is: ユーザーDelete is a delete control.
func TestAScriptWithoutSpacesBesideALatinWord(t *testing.T) {
	for _, label := range []string{"ユーザーDelete", "Deleteบัญชี", "Delete账户"} {
		if !Label(label) {
			t.Errorf("Label(%q) = false, want the delete control", label)
		}
	}
}

// A short translated verb in a path is prose, the way bare "cancel" is in an
// English path: /iptal-politikasi is a cancellation policy, not a cancellation.
func TestAShortTranslatedVerbInAPath(t *testing.T) {
	if URL("/iptal-politikasi") {
		t.Error("URL(\"/iptal-politikasi\") = true, want an ordinary policy page")
	}
	// the same word on a control and in a parameter still names the action
	for _, label := range []string{"İptal", "Sil", "Çıkış"} {
		if !Label(label) {
			t.Errorf("Label(%q) = false, want the control", label)
		}
	}
	if !URL("/users?iptal=1") {
		t.Error("URL(\"/users?iptal=1\") = false, want the cancel the parameter names")
	}
}

// The Turkish words for pay are payment names, so a parameter that carries one
// is a listing field until its value turns the payment on.
func TestTheTurkishPaymentNameIsAListingField(t *testing.T) {
	if URL("/plans?ödeme=monthly") {
		t.Error("URL(\"/plans?ödeme=monthly\") = true, want a listing field")
	}
	if !URL("/plans?ödeme=1") {
		t.Error("URL(\"/plans?ödeme=1\") = false, want the payment")
	}
}

// A parameter named in a script without spaces names the payment, with the same
// value rule as its Latin spelling.
func TestAJoinedScriptPaymentParameterName(t *testing.T) {
	if !URL("/shop?购买=1") {
		t.Error("URL(\"/shop?购买=1\") = false, want the purchase")
	}
	if URL("/shop?购买=monthly") {
		t.Error("URL(\"/shop?购买=monthly\") = true, want a listing field")
	}
}

// A short verb names the action as a whole path segment and as a parameter,
// and stays prose inside a compound path: /users/sil/42 deletes, /iptal-politikasi
// is a policy page.
func TestAShortVerbAsASegmentAndAsProse(t *testing.T) {
	for _, target := range []string{"/users/sil/42", "/users/cikis/42", "/users?sil=42", "/users?iptal=42", "/app#/users/sil"} {
		if !URL(target) {
			t.Errorf("URL(%q) = false, want the action", target)
		}
	}
	if URL("/iptal-politikasi") {
		t.Error("URL(\"/iptal-politikasi\") = true, want a policy page")
	}
}

// A label that names the purchase as part of a document about it is prose: a
// buying guide is not a buy button, while a plain or an urgent one is.
func TestAPurchaseGuideIsNotABuyButton(t *testing.T) {
	if Label("购买指南") {
		t.Error("Label(\"购买指南\") = true, want a guide")
	}
	for _, label := range []string{"购买", "立即购买", "取消订阅", "取消订单"} {
		if !Label(label) {
			t.Errorf("Label(%q) = false, want the control", label)
		}
	}
}
