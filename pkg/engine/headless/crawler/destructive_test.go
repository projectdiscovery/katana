package crawler

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func TestIsDestructiveElement(t *testing.T) {
	tests := []struct {
		name string
		el   *types.HTMLElement
		want bool
	}{
		{"delete button", &types.HTMLElement{TagName: "BUTTON", TextContent: " Delete account "}, true},
		{"logout link text", &types.HTMLElement{TagName: "A", TextContent: "Log out"}, true},
		{"sign out", &types.HTMLElement{TagName: "A", TextContent: "Sign Out"}, true},
		{"logout href", &types.HTMLElement{TagName: "A", TextContent: "Bye", Attributes: map[string]string{"href": "/auth/logout?next=/"}}, true},
		{"pay now value", &types.HTMLElement{TagName: "INPUT", Type: "submit", Value: "Pay now"}, true},
		{"camelCase id", &types.HTMLElement{TagName: "BUTTON", ID: "btnDeleteUser"}, true},
		{"snake case name", &types.HTMLElement{TagName: "BUTTON", Attributes: map[string]string{"name": "remove_item"}}, true},
		{"aria label", &types.HTMLElement{TagName: "BUTTON", Attributes: map[string]string{"aria-label": "Cancel subscription"}}, true},
		{"formaction", &types.HTMLElement{TagName: "BUTTON", Attributes: map[string]string{"formaction": "/orders/42/delete"}}, true},
		{"search button", &types.HTMLElement{TagName: "BUTTON", TextContent: "Search"}, false},
		{"login", &types.HTMLElement{TagName: "BUTTON", TextContent: "Log in"}, false},
		{"cancel alone", &types.HTMLElement{TagName: "BUTTON", TextContent: "Cancel"}, false},
		{"payload word inside", &types.HTMLElement{TagName: "A", TextContent: "Payload docs"}, false},
		{"paypal is not pay", &types.HTMLElement{TagName: "A", TextContent: "Paypal settings"}, false},
		{"long container text", &types.HTMLElement{TagName: "DIV", TextContent: "A long block of page text that happens to mention you can delete things somewhere in the middle of it"}, false},
		{"nil", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isDestructiveElement(tt.el))
		})
	}
}

func TestIsDestructiveForm(t *testing.T) {
	save := &types.HTMLElement{TagName: "BUTTON", Type: "submit", TextContent: "Save"}
	del := &types.HTMLElement{TagName: "BUTTON", Type: "submit", TextContent: "Delete"}

	require.False(t, isDestructiveForm(&types.HTMLForm{Action: "/profile"}, save))
	require.True(t, isDestructiveForm(&types.HTMLForm{Action: "/profile"}, del))
	require.True(t, isDestructiveForm(&types.HTMLForm{Action: "https://example.com/account/delete"}, save))
	require.True(t, isDestructiveForm(&types.HTMLForm{Action: "/logout"}, nil))
	require.False(t, isDestructiveForm(&types.HTMLForm{Action: "/search"}, nil))
	require.False(t, isDestructiveForm(nil, nil))
}
