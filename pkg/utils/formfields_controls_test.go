package utils

import (
	"net/url"
	"strings"
	"testing"

	"github.com/PuerkitoBio/goquery"
	"github.com/stretchr/testify/require"
)

func parseFormFields(t *testing.T, html string) []string {
	t.Helper()

	document, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	require.NoError(t, err, "could not read document")
	document.Url, _ = url.Parse("https://example.com/path")

	forms := ParseFormFields(document)
	require.Len(t, forms, 1, "expected one form")
	return forms[0].Parameters
}

func TestParseFormFieldsSkipsDisabledControls(t *testing.T) {
	parameters := parseFormFields(t, `<html><body>
	<form action="/submit">
		<input type="text" name="enabled">
		<input type="text" name="disabled_input" disabled>
		<input type="text" name="disabled_off" disabled="false">
		<textarea name="disabled_textarea" disabled></textarea>
		<select name="disabled_select" disabled><option>a</option></select>
		<input type="submit" name="send" disabled>
	</form>
</body></html>`)

	require.Equal(t, []string{"enabled"}, parameters)
}

func TestParseFormFieldsSkipsControlsInDisabledFieldset(t *testing.T) {
	parameters := parseFormFields(t, `<html><body>
	<form action="/submit">
		<input type="text" name="outside">
		<fieldset disabled>
			<legend><input type="text" name="in_legend"></legend>
			<input type="text" name="in_fieldset">
			<textarea name="textarea_in_fieldset"></textarea>
		</fieldset>
		<fieldset>
			<input type="text" name="in_enabled_fieldset">
		</fieldset>
	</form>
</body></html>`)

	require.Equal(t, []string{"outside", "in_legend", "in_enabled_fieldset"}, parameters)
}

func TestParseFormFieldsSkipsTemplateContent(t *testing.T) {
	parameters := parseFormFields(t, `<html><body>
	<form action="/submit">
		<input type="text" name="real">
		<template>
			<input type="text" name="in_template">
			<select name="select_in_template"><option>a</option></select>
		</template>
	</form>
</body></html>`)

	require.Equal(t, []string{"real"}, parameters)
}

func TestParseFormFieldsSkipsFormInTemplate(t *testing.T) {
	document, err := goquery.NewDocumentFromReader(strings.NewReader(`<html><body>
	<form action="/real"><input type="text" name="real"></form>
	<template><form action="/inert"><input type="text" name="inert"></form></template>
</body></html>`))
	require.NoError(t, err, "could not read document")
	document.Url, _ = url.Parse("https://example.com/path")

	forms := ParseFormFields(document)
	require.Len(t, forms, 1, "a form inside a template is never submitted")
	require.Equal(t, []string{"real"}, forms[0].Parameters)
}

func TestParseFormFieldsSkipsButtonlessInputTypes(t *testing.T) {
	parameters := parseFormFields(t, `<html><body>
	<form action="/submit">
		<input type="text" name="text">
		<input type="submit" name="submit">
		<input type="button" name="button">
		<input type="reset" name="reset">
	</form>
</body></html>`)

	require.Equal(t, []string{"text", "submit"}, parameters)
}

func TestParseFormFieldsKeepsAnInvalidInputType(t *testing.T) {
	parameters := parseFormFields(t, `<html><body>
	<form action="/submit">
		<input type="text" name="text">
		<input type=" button " name="spaced">
		<input type="BUTTON" name="upper">
	</form>
</body></html>`)

	require.Equal(t, []string{"text", "spaced"}, parameters, "an unknown type is a text input, and the keyword matches without regard to case")
}

// A declarative shadow root is attached to the element that holds it, so a form
// inside one is a real form and is reported. A plain template stays inert.
func TestParseFormFieldsReadsDeclarativeShadowRoot(t *testing.T) {
	document, err := goquery.NewDocumentFromReader(strings.NewReader(`<html><body>
	<login-box>
		<template shadowrootmode="open">
			<form action="/login" method="post"><input name="user"><input name="pass"></form>
		</template>
	</login-box>
	<template><form action="/inert"><input name="inert"></form></template>
</body></html>`))
	require.NoError(t, err, "could not read document")
	document.Url, _ = url.Parse("https://example.com/path")

	forms := ParseFormFields(document)
	require.Len(t, forms, 1, "the shadow root form is real and the plain template form is not")
	require.Equal(t, "https://example.com/login", forms[0].Action)
	require.Equal(t, []string{"user", "pass"}, forms[0].Parameters)
}

// A form inside a declarative shadow root is a real form, and the fieldset that
// wraps its host does not disable its controls: the control is not a descendant
// of that fieldset, so the browser submits it.
func TestControlInADeclarativeShadowRootIgnoresTheOuterDisabledFieldset(t *testing.T) {
	document, err := goquery.NewDocumentFromReader(strings.NewReader(
		`<fieldset disabled><login-box><template shadowrootmode="open"><form action="/login" method="post"><input name="user"></form></template></login-box></fieldset>`))
	require.NoError(t, err)

	forms := ParseFormFields(document)
	require.Len(t, forms, 1)
	require.Equal(t, "/login", forms[0].Action)
	require.Contains(t, forms[0].Parameters, "user", "the control in the shadow tree is submitted")
}

// A control with no name sends nothing the server can address, so it is not a
// parameter.
func TestControlWithAnEmptyNameIsNotAParameter(t *testing.T) {
	document, err := goquery.NewDocumentFromReader(strings.NewReader(
		`<form action="/search"><input name="q"><input name=""></form>`))
	require.NoError(t, err)

	forms := ParseFormFields(document)
	require.Len(t, forms, 1)
	require.Equal(t, []string{"q"}, forms[0].Parameters)
}

// A shadow root nested inside a form is a separate tree with no form owner, so
// the browser does not send its controls and the form list must not name them. A
// form that is itself inside a shadow root keeps its own controls.
func TestParseFormFieldsSkipsAControlInAShadowRootNestedInTheForm(t *testing.T) {
	document, err := goquery.NewDocumentFromReader(strings.NewReader(
		`<form action="/submit"><input name="real"><x-field><template shadowrootmode="open"><input name="inner"></template></x-field></form>`))
	require.NoError(t, err)

	forms := ParseFormFields(document)
	require.Len(t, forms, 1)
	require.Equal(t, []string{"real"}, forms[0].Parameters)
}
