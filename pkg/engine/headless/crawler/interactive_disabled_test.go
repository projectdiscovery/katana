package crawler

import (
	"context"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func TestIsElementDisabledInteractive(t *testing.T) {
	cases := map[string]struct {
		item     *types.HTMLElement
		disabled bool
	}{
		"enabled":        {item: &types.HTMLElement{}, disabled: false},
		"attribute":      {item: &types.HTMLElement{Attributes: map[string]string{"disabled": ""}}, disabled: true},
		"fieldset":       {item: &types.HTMLElement{Disabled: true}, disabled: true},
		"aria true":      {item: &types.HTMLElement{Attributes: map[string]string{"aria-disabled": "true"}}, disabled: true},
		"aria one":       {item: &types.HTMLElement{Attributes: map[string]string{"aria-disabled": "1"}}, disabled: true},
		"aria upper":     {item: &types.HTMLElement{Attributes: map[string]string{"aria-disabled": "TRUE"}}, disabled: true},
		"aria false":     {item: &types.HTMLElement{Attributes: map[string]string{"aria-disabled": "false"}}, disabled: false},
		"aria zero":      {item: &types.HTMLElement{Attributes: map[string]string{"aria-disabled": "0"}}, disabled: false},
		"nil attributes": {item: &types.HTMLElement{}, disabled: false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, tc.disabled, isElementDisabledInteractive(tc.item))
		})
	}
}

// A click on a control inside a disabled fieldset does nothing, so the click
// path refuses it instead of spending a click on it, and the candidate list
// does not offer it.
func TestClickRefusesAFieldsetDisabledControl(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/clicked" method="post">
			<fieldset disabled><button id="go" type="submit">Go</button></fieldset>
			<button id="enabled" type="submit">Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	c.options.InteractionSelector = "button, a, input"

	e := &interactiveExplorer{crawler: c, page: page, ctx: context.Background()}
	candidates, err := e.candidates(site.srv.URL + "/form")
	require.NoError(t, err)
	ids := []string{}
	for _, item := range candidates {
		ids = append(ids, item.ID)
	}
	require.NotContains(t, ids, "go", "a control inside a disabled fieldset is not a candidate")
	require.Contains(t, ids, "enabled")

	element, err := page.GetElementFromXpath(`//*[@id="go"]`)
	require.NoError(t, err)
	item := &types.HTMLElement{TagName: "BUTTON", ID: "go", XPath: `//*[@id="go"]`, Disabled: true}
	require.Error(t, e.click(item), "a click on a disabled control is refused")
	time.Sleep(500 * time.Millisecond)
	_, hits := site.submitted()
	require.Zero(t, hits, "a control inside a disabled fieldset is never clicked")
	_ = element
}
