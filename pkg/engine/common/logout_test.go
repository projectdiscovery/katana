package common

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsLogoutURL(t *testing.T) {
	logout := []string{
		"https://example.com/logout",
		"https://example.com/Logout.aspx",
		"https://example.com/logout-success",
		"https://example.com/logoutUser",
		"https://example.com/account/signout?next=/",
		"https://example.com/users/sign_out",
		"https://example.com/auth/log-out",
		"https://example.com/index.php?action=logout",
		"https://example.com/pt/sair",
		"https://example.com/es/salir?x=1",
		"https://example.com/api/disconnect",
		"https://example.com/session/terminate",
		"https://example.com/de/abmelden",
		"https://example.com/%6Cogout",
		"https://example.com/index.php?action=%6Cogout",
		"https://example.com/doLogout",
		"https://example.com/userlogout.php",
		"https://example.com/adminLogout",
		"https://example.com/memberSignOut.do",
		"https://example.com/api/doLogout",
		// camel case wins over the ordinary word dialog
		"https://example.com/diaLogout",
		"https://example.com/page?logout",
		"https://example.com/page?logout=1",
		"https://example.com/page?doLogout=1",
		"https://example.com/index.php?action=user_logout",
		"https://example.com/index.php?action=SignOut",
	}
	for _, u := range logout {
		require.True(t, isLogoutURL(u), u)
	}

	keep := []string{
		// a path is decoded once: %256C is a literal %6C, not an "l"
		"https://example.com/blog/%256Cogout",
		"https://example.com/blog-out-of-office",
		"https://example.com/dialogout",
		// pages that only mention the word
		"https://example.com/blog/logout-best-practices",
		"https://example.com/docs/api/logout",
		"https://example.com/page?ref=logout-banner",
		"https://example.com/page?utm_campaign=sign-out-offer",
		"https://example.com/catalog_outlet",
		"https://example.com/disconnected-states",
		"https://example.com/docs/terminate-contract",
		"https://example.com/ukraine-sairam",
		"https://logout.example.com/dashboard",
		"https://example.com/profile",
		"https://example.com/?next=%2Fdashboard",
	}
	for _, u := range keep {
		require.False(t, isLogoutURL(u), u)
	}
}
