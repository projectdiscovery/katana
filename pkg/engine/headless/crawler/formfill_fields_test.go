package crawler

import (
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// The fill pass only takes the controls a browser sends, so a suggestion is
// never spent on one it leaves out.
func TestFormControlIsFillable(t *testing.T) {
	cases := map[string]struct {
		field    *types.HTMLElement
		fillable bool
	}{
		"text input":      {field: &types.HTMLElement{TagName: "INPUT", Type: "text"}, fillable: true},
		"textarea":        {field: &types.HTMLElement{TagName: "TEXTAREA"}, fillable: true},
		"select":          {field: &types.HTMLElement{TagName: "SELECT"}, fillable: true},
		"disabled input":  {field: &types.HTMLElement{TagName: "INPUT", Type: "text", Disabled: true}, fillable: false},
		"disabled select": {field: &types.HTMLElement{TagName: "SELECT", Disabled: true}, fillable: false},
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
