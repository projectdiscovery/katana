package crawler

import (
	"net/url"
	"strings"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
)

// hostOfURL returns the host of a URL, or "" when it does not parse.
func hostOfURL(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return canonicalHost(parsed.Hostname())
}

// canonicalHost is the name a host's page budget is kept under. A host name is
// case insensitive, and a name written as an absolute one carries a trailing
// dot: every form of the same host has to share one budget, or a page that
// links the absolute name buys the host a second one.
func canonicalHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// navigationTarget returns the URL an action sends the browser to, or "" when
// the action names none, such as a click on a button, or will not navigate at
// all, such as a form fill with automatic form filling turned off. A queued link
// carries its resolved target on the element, and a form fill carries the target
// of the control the crawl submits it with.
func (c *Crawler) navigationTarget(action *types.Action) string {
	if action == nil {
		return ""
	}
	switch action.Type {
	case types.ActionTypeLoadURL:
		return action.Input
	case types.ActionTypeLeftClick, types.ActionTypeLeftClickDown:
		if action.Element != nil {
			return action.Element.Href
		}
	case types.ActionTypeFillForm:
		// processForm returns before it submits anything when the option is off,
		// so the action loads no page and sends no request
		if action.Form == nil || !c.options.AutomaticFormFill {
			return ""
		}
		return formSubmitTarget(action.Form)
	}
	return ""
}

// formSubmitTarget returns the URL a queued form fill sends the browser to. The
// crawl submits the form with its first submit control, and a formaction on that
// control overrides the form's action, so the control decides the destination.
func formSubmitTarget(form *types.HTMLForm) string {
	submitter := firstSubmitControl(form)
	if submitter == nil {
		// processForm fills the fields and clicks nothing, so a form without a
		// submit control sends no request
		return ""
	}
	formAction, ok := submitter.Attributes["formaction"]
	if !ok || formAction == "" {
		return form.Action
	}
	ref, err := url.Parse(formAction)
	if err != nil {
		return form.Action
	}
	base, err := url.Parse(form.Action)
	if err != nil {
		return formAction
	}
	// a relative formaction such as "?confirm=1" resolves against the page the
	// form was collected on, which the form action already names
	return base.ResolveReference(ref).String()
}

// firstSubmitControl returns the control processForm clicks to submit the form:
// the first submit input or button in document order. A control without an XPath
// is not clicked, so it is not the one that decides the destination.
func firstSubmitControl(form *types.HTMLForm) *types.HTMLElement {
	if form == nil {
		return nil
	}
	for _, field := range form.Elements {
		// a control that is disabled when the form is collected can be enabled by
		// the fill, and it is then the control the click goes to, so the first
		// submit control in document order is the one that decides the target
		// whether or not it is disabled now
		if field == nil || field.XPath == "" || field.Type != "submit" {
			continue
		}
		if field.TagName == "INPUT" || field.TagName == "BUTTON" {
			return field
		}
	}
	return nil
}
