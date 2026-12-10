package crawler

import (
	"strings"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/projectdiscovery/katana/pkg/utils/destructive"
	"github.com/projectdiscovery/rod"
)

// The word lists and the predicates on a target live in pkg/utils/destructive,
// so the engines that submit a form without a browser reach the same verdict as
// the gates below.

// isDestructiveLabel reports whether a display label, such as the text of a
// button, names a destructive action.
func isDestructiveLabel(s string) bool {
	return destructive.Label(s)
}

// isDestructiveIdentifier reports whether an identifier, such as an id, a name
// or a url path, names a destructive action.
func isDestructiveIdentifier(s string) bool {
	return destructive.Identifier(s)
}

// isDestructiveURL reports whether the path of a link or form target names a
// destructive action, such as /logout or /account/delete.
func isDestructiveURL(raw string) bool {
	return destructive.URL(raw)
}

// isDestructiveTarget reports whether a form posts to a destructive action: a
// path that isDestructiveURL flags, or one with a segment that names a payment
// or purchase.
func isDestructiveTarget(raw string) bool {
	return destructive.Target(raw)
}

// maxLabelLen keeps the text of large containers, which hold the words of the
// whole page, from being read as the label of a single control.
const maxLabelLen = 60

// isControl reports whether e is a control, whose whole text is its label. The
// text of any other element may be that of a large container, which holds the
// words of the whole page.
func isControl(e *types.HTMLElement) bool {
	switch strings.ToUpper(e.TagName) {
	case "BUTTON", "A", "INPUT", "SUMMARY":
		return true
	}
	return strings.EqualFold(e.Attributes["role"], "button")
}

// isDestructiveElement reports whether activating element looks irreversible.
func isDestructiveElement(e *types.HTMLElement) bool {
	if e == nil {
		return false
	}
	// A control states what it does however long its label is; only the text of
	// a container is cut short.
	if text := strings.TrimSpace(e.TextContent); (isControl(e) || len(text) <= maxLabelLen) && isDestructiveLabel(text) {
		return true
	}
	for _, label := range []string{e.Value, e.Attributes["aria-label"], e.Attributes["title"], e.Attributes["alt"]} {
		if isDestructiveLabel(label) {
			return true
		}
	}
	for _, identifier := range []string{e.ID, e.Attributes["name"]} {
		if isDestructiveIdentifier(identifier) {
			return true
		}
	}
	return isDestructiveURL(e.Attributes["href"]) || isDestructiveTarget(e.Attributes["formaction"])
}

// isDestructiveForm reports whether submitting form through submit looks
// irreversible, judged by the submit button and the target the browser submits
// to: the formaction of the button when it has one, else the action of the form.
func isDestructiveForm(form *types.HTMLForm, submit *types.HTMLElement) bool {
	if isDestructiveElement(submit) {
		return true
	}
	if submit != nil && submit.Attributes["formaction"] != "" {
		return false
	}
	if form == nil {
		return false
	}
	return isDestructiveTarget(form.Action)
}

// isDestructiveSubmitTarget reports whether the control el posts a form to a
// destructive action, as the browser resolves it: the formaction of the control,
// else the action of its form, against the page. A control without a form, or one that does not
// submit it, is not judged here. When the browser cannot say, the control is taken for
// destructive: the gate does not open on an error.
func isDestructiveSubmitTarget(el *rod.Element) bool {
	// formAction alone is the url of the page when the control has no
	// formaction, so the form action is read apart
	// the form action is read through the prototype getter: a control named
	// "action" inside the form shadows form.action
	target, err := el.Eval(`() => !this.form || !["submit", "image"].includes(this.type) ? "" : this.hasAttribute("formaction") ? this.formAction : Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, "action").get.call(this.form)`)
	if err != nil {
		return true
	}
	return isDestructiveTarget(target.Value.Str())
}
