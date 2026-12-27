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
