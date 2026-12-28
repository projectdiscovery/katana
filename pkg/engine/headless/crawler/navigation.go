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
	return parsed.Hostname()
}

// originOfURL returns the scheme, host and port of a URL, or "" when it does
// not parse or names no host.
func originOfURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	port := parsed.Port()
	if (parsed.Scheme == "http" && port == "80") || (parsed.Scheme == "https" && port == "443") {
		port = ""
	}
	host := strings.ToLower(parsed.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	return strings.ToLower(parsed.Scheme) + "://" + host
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
	return formSubmitTargetFor(form, firstSubmitControl(form))
}

// formSubmitTargetFor returns the URL submitting form through submitter sends
// the browser to. A form without a submit control sends no request.
func formSubmitTargetFor(form *types.HTMLForm, submitter *types.HTMLElement) string {
	if form == nil || submitter == nil {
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

// loginSubmitAllowed reports whether a login form may receive the credentials.
// Once a session is established, relogin keeps them on the login origin, so a
// form on that origin whose action or formaction posts to another host is
// skipped.
func loginSubmitAllowed(form *types.HTMLForm, pageURL string, loggedIn bool, loginHost string) bool {
	if !loggedIn || loginHost == "" {
		return true
	}
	target := formSubmitTargetFor(form, loginSubmitControl(form))
	if target == "" {
		target = pageURL
	} else if parsed, err := url.Parse(target); err == nil && !parsed.IsAbs() {
		if base, baseErr := url.Parse(pageURL); baseErr == nil {
			target = base.ResolveReference(parsed).String()
		}
	}
	origin := originOfURL(target)
	return origin == "" || origin == loginHost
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

// loginSubmitControl returns the control submitLoginForm clicks for a login
// form: the first submit control with an explicit type=submit attribute, so an
// untyped button such as a show-password toggle does not take the click, and
// otherwise the first submit control.
func loginSubmitControl(form *types.HTMLForm) *types.HTMLElement {
	if form == nil {
		return nil
	}
	for _, field := range form.Elements {
		if field == nil || field.XPath == "" || field.Type != "submit" {
			continue
		}
		if field.TagName != "INPUT" && field.TagName != "BUTTON" {
			continue
		}
		if strings.EqualFold(field.Attributes["type"], "submit") {
			return field
		}
	}
	return firstSubmitControl(form)
}
