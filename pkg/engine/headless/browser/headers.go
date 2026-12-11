package browser

import (
	"strings"

	"github.com/projectdiscovery/katana/pkg/utils"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/proto"
)

// applyBrowserHeaders seeds Cookie via the browser cookie jar (scoped to
// cookieURL) and returns the remaining custom headers for per-request
// injection. Page-wide SetExtraHeaders is intentionally avoided so values
// like Authorization are not leaked to CDN or other third-party hosts.
func applyBrowserHeaders(page *rod.Page, headers map[string]string, cookieURL string) (map[string]string, error) {
	cookies, extra := splitCustomHeaders(headers, cookieURL)
	if len(cookies) > 0 {
		if err := page.SetCookies(cookies); err != nil {
			return nil, err
		}
	}
	return extra, nil
}

// splitCustomHeaders separates Cookie (jar-scoped) from other -H values.
func splitCustomHeaders(headers map[string]string, cookieURL string) ([]*proto.NetworkCookieParam, map[string]string) {
	if len(headers) == 0 {
		return nil, nil
	}
	extra := make(map[string]string)
	var cookies []*proto.NetworkCookieParam
	for name, value := range headers {
		if strings.EqualFold(name, "Cookie") {
			cookies = append(cookies, parseCookieHeader(value, cookieURL)...)
			continue
		}
		extra[name] = value
	}
	if len(extra) == 0 {
		extra = nil
	}
	return cookies, extra
}

func parseCookieHeader(raw, targetURL string) []*proto.NetworkCookieParam {
	var cookies []*proto.NetworkCookieParam
	for _, pair := range strings.Split(raw, ";") {
		name, value, found := strings.Cut(strings.TrimSpace(pair), "=")
		name = strings.TrimSpace(name)
		if !found || name == "" {
			continue
		}
		cookies = append(cookies, &proto.NetworkCookieParam{
			Name: name, Value: strings.TrimSpace(value), URL: targetURL, Path: "/",
		})
	}
	return cookies
}

// shouldAttachExtraHeaders reports whether non-cookie custom headers go with
// reqURL. Like the standard engine, they follow the crawl scope, so third-party
// resources the page loads never receive them. Requests to the root URL's
// origin always get them, so URL patterns (-cs, -cos) do not strip them from
// the target's own scripts and API calls. Without a scope validator they stay
// on the root URL's origin.
func shouldAttachExtraHeaders(reqURL string, validate ScopeValidator, rootURL string) bool {
	if utils.SameOrigin(rootURL, reqURL) {
		return true
	}
	return validate != nil && validate(reqURL)
}

// mergeRequestHeaders builds Fetch.continueRequest headers: existing request
// headers with extra overlayed. A non-nil Headers value replaces the whole set.
func mergeRequestHeaders(existing proto.NetworkHeaders, extra map[string]string) []*proto.FetchHeaderEntry {
	if len(extra) == 0 {
		return nil
	}
	out := make([]*proto.FetchHeaderEntry, 0, len(existing)+len(extra))
	seen := make(map[string]struct{}, len(extra))
	for name, value := range extra {
		out = append(out, &proto.FetchHeaderEntry{Name: name, Value: value})
		seen[strings.ToLower(name)] = struct{}{}
	}
	for name, value := range existing {
		if _, ok := seen[strings.ToLower(name)]; ok {
			continue
		}
		out = append(out, &proto.FetchHeaderEntry{Name: name, Value: value.Str()})
	}
	return out
}

// isFetchRequestStage is true for Fetch pauses before the request is sent.
func isFetchRequestStage(e *proto.FetchRequestPaused) bool {
	return e != nil && e.ResponseStatusCode == nil && e.ResponseErrorReason == ""
}

// withHostHeaders returns extra with the -host-header values for the request
// on top. A Cookie value is joined to the one the request already carries.
func withHostHeaders(extra, host map[string]string, existing proto.NetworkHeaders) map[string]string {
	if len(host) == 0 {
		return extra
	}
	merged := make(map[string]string, len(extra)+len(host))
	for name, value := range extra {
		merged[name] = value
	}
	for name, value := range host {
		current := ""
		for k, v := range merged {
			if strings.EqualFold(k, name) {
				current = v
				delete(merged, k)
			}
		}
		if current == "" {
			for k, v := range existing {
				if strings.EqualFold(k, name) {
					current = v.Str()
				}
			}
		}
		merged[name] = utils.MergeHeaderValue(name, current, value)
	}
	return merged
}
