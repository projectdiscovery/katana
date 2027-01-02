package utils

import (
	"net/url"
	"strings"

	"github.com/projectdiscovery/katana/pkg/navigation"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/utils/generic"
	urlutil "github.com/projectdiscovery/utils/url"
)

// FormActionBase returns the URL a form's relative action resolves against:
// the first <base href> in the document, outside <template> contents, when it
// holds an absolute http(s) URL, else the document URL. The boolean reports
// whether a <base href> was used. Mirrors how the response parsers resolve
// references against the document base.
func FormActionBase(document *goquery.Document) (*url.URL, bool) {
	if document.Url == nil {
		return nil, false
	}
	var href string
	var found bool
	document.Find("base[href]").EachWithBreak(func(_ int, s *goquery.Selection) bool {
		if s.Get(0).Namespace != "" || s.ParentsFiltered("template").Length() > 0 {
			return true
		}
		href, found = s.Attr("href")
		return false
	})
	href = strings.TrimSpace(href)
	if !found || href == "" {
		return document.Url, false
	}
	base, err := document.Url.Parse(href)
	if err != nil || base.Hostname() == "" || (base.Scheme != "http" && base.Scheme != "https") {
		return document.Url, false
	}
	return base, true
}

// controlIsDisabled reports whether a form control is disabled, either by its
// own attribute or by a disabled fieldset it sits in. A control inside the
// first <legend> of a disabled fieldset stays enabled, as it does in a browser.
func controlIsDisabled(control *goquery.Selection) bool {
	if _, ok := control.Attr("disabled"); ok {
		return true
	}
	disabled := false
	// A control inside a declarative shadow root is not a descendant of the
	// elements outside that root, so a disabled fieldset around the host does not
	// disable it. The walk stops at the nearest shadow-root template, and a
	// fieldset inside that root is still read.
	control.ParentsFiltered("fieldset[disabled], template[shadowrootmode]").EachWithBreak(func(_ int, ancestor *goquery.Selection) bool {
		if ancestor.Get(0).Data == "template" {
			return false
		}
		legend := ancestor.ChildrenFiltered("legend").First()
		if legend.Length() > 0 && control.Parents().FilterSelection(legend).Length() > 0 {
			return true
		}
		disabled = true
		return false
	})
	return disabled
}

// inInertTemplate reports whether s sits inside a template whose contents are
// never rendered. A template with shadowrootmode is a declarative shadow root:
// it is attached to the element that holds it, so a form inside it is a real
// form, while a plain template is inert until script clones it out.
func inInertTemplate(s *goquery.Selection) bool {
	inert := false
	s.ParentsFiltered("template").EachWithBreak(func(_ int, template *goquery.Selection) bool {
		if _, ok := template.Attr("shadowrootmode"); ok {
			return true
		}
		inert = true
		return false
	})
	return inert
}

// inShadowRootBetween reports whether control sits inside a declarative shadow
// root nested in form. The browser keeps that tree separate from the form, so the
// control has no form owner and is not sent; a form that is itself inside a
// shadow root keeps its own controls.
func inShadowRootBetween(control, form *goquery.Selection) bool {
	found := false
	control.ParentsFiltered("template[shadowrootmode]").EachWithBreak(func(_ int, template *goquery.Selection) bool {
		if template.Parents().FilterSelection(form).Length() > 0 {
			found = true
			return false
		}
		return true
	})
	return found
}

// controlIsSubmittable reports whether a form sends a control on submit. A
// disabled control and a control inside an inert template are never sent, and
// neither is a button or reset input, which submit nothing on their own.
func controlIsSubmittable(control *goquery.Selection) bool {
	if inInertTemplate(control) {
		return false
	}
	if controlIsDisabled(control) {
		return false
	}
	if control.Get(0).Data == "input" {
		switch strings.ToLower(control.AttrOr("type", "text")) {
		case "button", "reset":
			return false
		}
	}
	return true
}

// parses form, input, textarea & select elements
func ParseFormFields(document *goquery.Document) []navigation.Form {
	var forms []navigation.Form

	document.Find("form").Each(func(i int, formElem *goquery.Selection) {
		// a form inside a template is inert until script clones it out, unless
		// the template is a declarative shadow root
		if inInertTemplate(formElem) {
			return
		}

		form := navigation.Form{}

		action, _ := formElem.Attr("action")
		method, _ := formElem.Attr("method")
		enctype, _ := formElem.Attr("enctype")

		if method == "" {
			method = "GET"
		}
		// the method keyword matches without regard to case, as it does in
		// the form parser, so it is normalized before the enctype default is
		// decided and before it is reported
		method = strings.ToUpper(method)

		if enctype == "" && method != "GET" {
			enctype = "application/x-www-form-urlencoded"
		}

		if actionUrl, err := urlutil.ParseURL(action, true); err == nil {
			// do not modify absolute urls and windows paths
			if actionUrl.IsAbs() || strings.HasPrefix(action, "//") || strings.HasPrefix(action, "\\") {
				// keep absolute urls as is
				_ = action
			} else if base, hasBase := FormActionBase(document); base != nil {
				// concatenate relative urls with base url
				// clone base url
				cloned, err := urlutil.ParseURL(base.String(), true)
				if err != nil {
					return
				}

				if rel, err := url.Parse(action); hasBase && strings.HasPrefix(action, "/") && err == nil {
					// a root-relative action keeps the base's scheme and host but not
					// its query or fragment, like a browser
					action = base.ResolveReference(rel).String()
				} else if strings.HasPrefix(action, "/") {
					// relative path
					// 	<form action=/root_rel></form> => https://example.com/root_rel
					_ = cloned.UpdateRelPath(action, true)
					action = cloned.String()
				} else if rel, err := url.Parse(action); hasBase && err == nil {
					// resolve like a browser against the <base href>
					action = base.ResolveReference(rel).String()
				} else {
					// 	<form action=path_rel></form> => https://example.com/path/path_rel
					if err := cloned.MergePath(action, false); err != nil {
						return
					}
					action = cloned.String()
				}
			}
		} else {
			action = document.Url.String()
		}

		form.Method = method
		form.Action = action
		form.Enctype = enctype

		formElem.Find("input, textarea, select").Each(func(i int, inputElem *goquery.Selection) {
			// a control in a shadow root nested in this form is in a separate
			// tree with no form owner, so the browser never sends it
			if inShadowRootBetween(inputElem, formElem) {
				return
			}
			name, ok := inputElem.Attr("name")
			// a control without a name sends nothing the server can address, and a
			// name="" is not a parameter either
			if !ok || name == "" || !controlIsSubmittable(inputElem) {
				return
			}

			form.Parameters = append(form.Parameters, name)
		})

		if !generic.EqualsAll("", form.Action, form.Method, form.Enctype) || len(form.Parameters) > 0 {
			forms = append(forms, form)
		}
	})

	return forms
}
