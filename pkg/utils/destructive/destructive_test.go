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
