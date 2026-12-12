package utils

import (
	"net/url"
	"strings"

	"github.com/projectdiscovery/katana/pkg/navigation"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/utils/generic"
	urlutil "github.com/projectdiscovery/utils/url"
)

// formActionBase returns the URL a form's relative action resolves against:
// the first <base href> in the document, outside <template> contents, when it
// holds an absolute http(s) URL, else the document URL. The boolean reports
// whether a <base href> was used. Mirrors how the response parsers resolve
// references against the document base.
func formActionBase(document *goquery.Document) (*url.URL, bool) {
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

// parses form, input, textarea & select elements
func ParseFormFields(document *goquery.Document) []navigation.Form {
	var forms []navigation.Form

	document.Find("form").Each(func(i int, formElem *goquery.Selection) {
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
			} else if base, hasBase := formActionBase(document); base != nil {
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
			name, ok := inputElem.Attr("name")
			if !ok {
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
