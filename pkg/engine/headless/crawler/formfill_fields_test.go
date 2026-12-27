package crawler

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// The fill pass only takes the controls a browser sends, so a suggestion is
// never spent on one it leaves out. A control that is disabled when the form is
// collected is a field all the same: another field's handler can enable it
// during the fill, and the pass skips it only while it is still disabled.
func TestFormControlIsFillable(t *testing.T) {
	cases := map[string]struct {
		field    *types.HTMLElement
		fillable bool
	}{
		"text input":      {field: &types.HTMLElement{TagName: "INPUT", Type: "text"}, fillable: true},
		"textarea":        {field: &types.HTMLElement{TagName: "TEXTAREA"}, fillable: true},
		"select":          {field: &types.HTMLElement{TagName: "SELECT"}, fillable: true},
		"disabled input":  {field: &types.HTMLElement{TagName: "INPUT", Type: "text", Disabled: true}, fillable: true},
		"disabled select": {field: &types.HTMLElement{TagName: "SELECT", Disabled: true}, fillable: true},
		"disabled area":   {field: &types.HTMLElement{TagName: "TEXTAREA", Disabled: true}, fillable: true},
		"reset input":     {field: &types.HTMLElement{TagName: "INPUT", Type: "reset"}, fillable: false},
		"button input":    {field: &types.HTMLElement{TagName: "INPUT", Type: "button"}, fillable: false},
		"submit input":    {field: &types.HTMLElement{TagName: "INPUT", Type: "submit"}, fillable: false},
		"submit button":   {field: &types.HTMLElement{TagName: "BUTTON", Type: "submit"}, fillable: false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.fillable, formControlIsFillable(tc.field))
		})
	}
}

// A submit control that is disabled when the form is collected still decides
// where the form goes: the fill can enable it, and the click then goes to it.
// The navigation gate reads the same control to decide whether to charge the
// submission to the rate limit and the -mdp budget.
func TestFirstSubmitControlKeepsADisabledControl(t *testing.T) {
	form := &types.HTMLForm{Elements: []*types.HTMLElement{
		{TagName: "INPUT", Type: "text", XPath: `//form/input[1]`},
		{TagName: "BUTTON", Type: "submit", Disabled: true, XPath: `//form/button[1]`},
		{TagName: "BUTTON", Type: "submit", XPath: `//form/button[2]`},
	}}

	submit := firstSubmitControl(form)
	require.NotNil(t, submit)
	require.Equal(t, `//form/button[1]`, submit.XPath, "the first submit control decides the target, disabled or not")
}
