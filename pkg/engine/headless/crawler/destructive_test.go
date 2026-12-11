package crawler

import (
	"context"
	"io"
	"log/slog"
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
		{"send message", &types.HTMLElement{TagName: "BUTTON", TextContent: "Send message"}, true},
		{"send form action", &types.HTMLElement{TagName: "A", TextContent: "Go", Attributes: map[string]string{"href": "/messages/send"}}, true},
		{"sender is not send", &types.HTMLElement{TagName: "A", TextContent: "Sender settings"}, false},
		{"long button label", &types.HTMLElement{TagName: "BUTTON", TextContent: "Permanently delete my account and all of the personal data associated with it"}, true},
		{"long aria label", &types.HTMLElement{TagName: "DIV", Attributes: map[string]string{"role": "button", "aria-label": "Permanently delete my account and all of the personal data associated with it"}}, true},
		{"long link text", &types.HTMLElement{TagName: "A", TextContent: "Permanently delete my account and all of the personal data associated with it"}, true},
		{"PayPal display label", &types.HTMLElement{TagName: "A", TextContent: "PayPal settings"}, false},
		{"transfer in a path", &types.HTMLElement{TagName: "A", TextContent: "Read more", Attributes: map[string]string{"href": "/blog/transfer-learning-guide"}}, false},
		{"pay in a path", &types.HTMLElement{TagName: "A", TextContent: "Pricing", Attributes: map[string]string{"href": "/pay-per-click"}}, false},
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

	// the browser submits to the formaction of the button, not to the form action
	preview := &types.HTMLElement{TagName: "BUTTON", Type: "submit", TextContent: "Preview", Attributes: map[string]string{"formaction": "/preview"}}
	require.False(t, isDestructiveForm(&types.HTMLForm{Action: "/account/delete"}, preview))
	remove := &types.HTMLElement{TagName: "BUTTON", Type: "submit", TextContent: "Go", Attributes: map[string]string{"formaction": "/account/delete"}}
	require.True(t, isDestructiveForm(&types.HTMLForm{Action: "/profile"}, remove))
}

// the gate skips a click before it touches the page, so a destructive click is
// dropped even without a browser
func TestDispatchCrawlAction_skipsDestructiveClick(t *testing.T) {
	action := &types.Action{
		Type:    types.ActionTypeLeftClick,
		Element: &types.HTMLElement{TagName: "BUTTON", TextContent: "Delete account", XPath: "//button"},
	}
	c := &Crawler{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	require.NoError(t, c.dispatchCrawlAction(context.Background(), action, nil, true))
	action.Type = types.ActionTypeLeftClickDown
	require.NoError(t, c.dispatchCrawlAction(context.Background(), action, nil, true))
}

func TestIsDestructiveTarget(t *testing.T) {
	for _, target := range []string{"/payments/purchase", "https://shop.example/checkout", "/api/v1/transfer", "/cart/pay-now", "/orders/42/delete", "/messages/send", "/donate.php"} {
		require.True(t, isDestructiveTarget(target), target)
	}
	// prose paths that only contain the word are not endpoints
	for _, target := range []string{"", "/blog/transfer-learning-guide", "/pay-per-click", "/search", "/profile", "/docs/remove-duplicates-in-sql"} {
		require.False(t, isDestructiveTarget(target), target)
	}
	// a form posted to a payment endpoint is destructive whatever its button says
	require.True(t, isDestructiveForm(&types.HTMLForm{Action: "/payments/purchase"}, &types.HTMLElement{TagName: "BUTTON", TextContent: "Continue"}))
	require.False(t, isDestructiveForm(&types.HTMLForm{Action: "/blog/transfer-learning-guide"}, &types.HTMLElement{TagName: "BUTTON", TextContent: "Continue"}))
}

// The segment table names payment endpoints in hyphenated form, but routes are
// written with underscores or camelCase just as often. The same endpoint must be
// refused whatever the separator it is written with.
func TestIsDestructiveTargetSeparatorVariants(t *testing.T) {
	for _, target := range []string{
		"/cart/place_order",
		"/cart/placeOrder",
		"/shop/buy_now",
		"/shop/buyNow",
		"/api/v1/pay_now",
		"/api/v1/payNow",
		"/orders/confirm_order",
		"/api/confirm_purchase",
		"/api/confirmPurchase",
		"/checkout/place-order",
		"/checkOut",
		"/api/checkOut",
		"/shop/checkout",
	} {
		require.True(t, isDestructiveTarget(target), target)
	}
	// a segment that only contains the words is still not one of them
	for _, target := range []string{"/blog/buy-now-or-later", "/docs/place-orders-in-sql"} {
		require.False(t, isDestructiveTarget(target), target)
	}
}
