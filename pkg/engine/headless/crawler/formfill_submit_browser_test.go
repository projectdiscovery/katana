package crawler

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A browser never sends a disabled control, so filling one spends a
// suggestion on a field that is not in the request.
func TestFormFillSkipsDisabledControls(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input type="text" name="city">
			<input type="text" name="disabled_field" disabled>
			<textarea name="disabled_area" disabled></textarea>
			<select name="disabled_select" disabled><option value="a" selected>a</option></select>
			<button type="submit">Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)

	values, _ := site.submitted()
	require.NotEmpty(t, values.Get("city"), "the enabled input is filled")
	require.False(t, values.Has("disabled_field"), "a disabled input is never submitted")
	require.False(t, values.Has("disabled_area"), "a disabled textarea is never submitted")
	require.False(t, values.Has("disabled_select"), "a disabled select is never submitted")
}

// A click on a disabled submit button does nothing, so a form whose first
// submit control is disabled is never submitted at all.
func TestFormFillUsesAnEnabledSubmitButton(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input type="text" name="city">
			<button type="submit" disabled>Go</button>
			<button type="submit">Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)

	values, _ := site.submitted()
	require.NotEmpty(t, values.Get("city"), "the form is submitted through the enabled button")
}

// A multiple select sends every option it has selected, so a single suggested
// value must not replace the ones the page already had selected.
func TestFormFillKeepsEverySelectedOptionOfMultipleSelect(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<select name="tags" multiple>
				<option value="a" selected>a</option>
				<option value="b" selected>b</option>
				<option value="c">c</option>
			</select>
			<button type="submit">Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)

	values, _ := site.submitted()
	require.ElementsMatch(t, []string{"a", "b"}, values["tags"], "both selected options are submitted")
}

// Template contents are inert until script clones them out, so a form never
// sends a control that only exists inside a template.
func TestFormFillSkipsTemplateContent(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input type="text" name="city">
			<template>
				<input type="text" name="inert_field">
				<select name="inert_select"><option value="a" selected>a</option></select>
			</template>
			<button type="submit">Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)

	values, _ := site.submitted()
	require.NotEmpty(t, values.Get("city"), "the real input is filled")
	require.False(t, values.Has("inert_field"), "a control inside a template is never submitted")
	require.False(t, values.Has("inert_select"), "a select inside a template is never submitted")
}

// A control inside a disabled fieldset is disabled even though it carries no
// attribute of its own, and one in that fieldset's first legend is not.
func TestFormElementsReadEffectiveDisabledness(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input type="text" name="outside">
			<fieldset disabled>
				<legend><input type="text" name="in_legend"></legend>
				<input type="text" name="in_fieldset">
				<select name="select_in_fieldset"><option value="a">a</option></select>
			</fieldset>
		</form>`)
	page := fillPage(t, site)
	form := formByID(t, page, "f")

	disabled := map[string]bool{}
	for _, field := range form.Elements {
		disabled[field.Attributes["name"]] = field.Disabled
	}
	// a missing key would satisfy require.False below, so the controls this test
	// is about are asserted to be there first
	require.Contains(t, disabled, "outside")
	require.Contains(t, disabled, "in_legend")
	require.Contains(t, disabled, "in_fieldset")
	require.Contains(t, disabled, "select_in_fieldset")
	require.False(t, disabled["outside"])
	require.False(t, disabled["in_legend"], "a control in the first legend of a disabled fieldset stays enabled")
	require.True(t, disabled["in_fieldset"])
	require.True(t, disabled["select_in_fieldset"])
}

// A form that keeps its submit button disabled until a field is filled is
// submitted, so the control to click is chosen after the fill.
func TestFormFillSubmitsThroughAButtonTheFillEnabled(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input type="text" name="city" oninput="document.getElementById('go').disabled = this.value === ''">
			<button type="submit" id="go" disabled>Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)

	values, _ := site.submitted()
	require.NotEmpty(t, values.Get("city"), "the form is submitted once the fill enables the button")
}

// A field can be enabled by the fill itself: the page waits for the first value
// before it lets the rest of the form be sent. A field that is disabled when the
// form is collected and enabled by the fill still has to be filled, or a
// required field stays empty and Chrome refuses to submit.
func TestFormFillFillsAFieldAnotherFieldEnables(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input type="text" name="city" oninput="document.getElementById('zip').disabled = this.value === ''">
			<input type="text" id="zip" name="zip" required disabled>
			<button type="submit">Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)

	values, _ := site.submitted()
	require.NotEmpty(t, values.Get("city"), "the enabled input is filled")
	require.NotEmpty(t, values.Get("zip"), "the field the fill enabled is filled too")
}

// A page can enable the submit button a moment after the last field is filled,
// with a debounce or an async validator. Reading the button once, right after
// the fill, misses it and the form is never submitted.
func TestFormFillWaitsForASubmitButtonThePageEnablesLate(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input type="text" name="city" oninput="setTimeout(() => document.getElementById('go').disabled = false, 300)">
			<button type="submit" id="go" disabled>Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)

	values, _ := site.submitted()
	require.NotEmpty(t, values.Get("city"), "the form is submitted once the page enables the button")
}

// The first submit control in document order is the one the form is submitted
// with. When a page enables "Continue" a moment after the fill, a later "Back"
// that is already enabled must not take its place: the earlier control gets the
// wait first.
func TestFormFillWaitsForAnEarlierSubmitBeforeALaterEnabledOne(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input type="text" name="city" oninput="setTimeout(() => document.getElementById('go').disabled = false, 300)">
			<button type="submit" id="go" formaction="/continue" disabled>Continue</button>
			<button type="submit" formaction="/back">Back</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)

	require.Equal(t, "/continue", site.submittedPath(), "the form was submitted through a secondary button")
}

// A control that is disabled when the form is collected must not take the name of
// an enabled one: its suggestion would win and the enabled control would be left
// empty, which stops Chrome from submitting a required field.
func TestFormFillKeepsTheEnabledControlOfASharedName(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input type="radio" name="plan" value="basic" required>
			<input type="radio" name="plan" value="pro" disabled>
			<input type="text" name="state" required>
			<select name="state" disabled><option value="CA">CA</option></select>
			<button type="submit">Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)

	values, _ := site.submitted()
	require.Equal(t, "basic", values.Get("plan"), "the enabled option is the one that is ticked")
	require.NotEmpty(t, values.Get("state"), "the enabled text input is filled")
}

// A checkbox the page enables a moment after the fill is still ticked: the state
// is polled for a short bounded time instead of read once.
func TestFormFillTicksAChoiceThePageEnablesLate(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/submit" method="post">
			<input type="text" name="city" oninput="setTimeout(() => document.getElementById('t').disabled = false, 150)">
			<input type="checkbox" id="t" name="terms" value="yes" required disabled>
			<button type="submit">Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)

	values, _ := site.submitted()
	require.Equal(t, "yes", values.Get("terms"), "the checkbox the page enabled is ticked")
}

// A destructive submit control the page enables on input is judged by its label
// once the fill enables it, so it is not clicked.
func TestFormFillRefusesADestructiveButtonTheFillEnabled(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/account/settings" method="post">
			<input type="text" name="email" oninput="document.getElementById('go').disabled = this.value === ''">
			<button type="submit" id="go" disabled>Delete account</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	time.Sleep(time.Second)
	_, hits := site.submitted()
	require.Zero(t, hits, "a destructive control is not clicked once the fill enables it")
}

// A formaction the fill adds to the newly enabled submit control decides the
// target, so a safe live target is submitted even when the form action is
// destructive.
func TestFormFillSubmitsThroughAButtonTheFillGaveASafeTarget(t *testing.T) {
	site := newFillSite(t, `
		<form id="f" action="/delete" method="post">
			<input type="text" name="city" oninput="const b = document.getElementById('go'); b.disabled = false; b.setAttribute('formaction', '/search');">
			<button type="submit" id="go" disabled>Search</button>
			<button type="submit" formaction="/search">Go</button>
		</form>`)
	page := fillPage(t, site)
	c := fillCrawler()
	require.NoError(t, c.processForm(context.Background(), page, formByID(t, page, "f")))
	require.Eventually(t, func() bool { _, hits := site.submitted(); return hits == 1 }, 5*time.Second, 100*time.Millisecond)
	require.Equal(t, "/search", site.submittedPath(), "the live formaction on the enabled button decides the target")
}
