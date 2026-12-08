package parser

import (
	"regexp"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
)

var (
	// cssURLRegex matches url(...) with an optional quote
	cssURLRegex = regexp.MustCompile(`(?i)url\(\s*(?:"([^"]*)"|'([^']*)'|([^)\s'"]*))\s*\)`)
	// cssImportRegex matches @import "..." and @import '...'; the url(...)
	// form is found by cssURLRegex
	cssImportRegex = regexp.MustCompile(`(?i)@import\s+(?:"([^"]*)"|'([^']*)')`)
	// handlerNavigationRegex matches the navigations an inline event handler
	// makes with a string literal: location = '/x', location.href = '/x',
	// location.assign('/x'), location.replace('/x') on the global, window,
	// document, self, top or parent location, and window.open('/x'). The
	// leading group keeps a name such as user.location or xhr.open, which is
	// not a navigation, from matching.
	handlerNavigationRegex = regexp.MustCompile(`(?:^|[^\w$.])(?:(?:(?:window|document|self|top|parent)\.)?location(?:\.href)?\s*=\s*(?:"([^"]+)"|'([^']+)')|(?:(?:window|document|self|top|parent)\.)?location\.(?:assign|replace)\(\s*(?:"([^"]+)"|'([^']+)')|window\.open\(\s*(?:"([^"]+)"|'([^']+)'))`)
)

// firstSubmatch returns the first non-empty capture group
func firstSubmatch(match []string) string {
	for _, group := range match[1:] {
		if group != "" {
			return strings.TrimSpace(group)
		}
	}
	return ""
}

// cssReferenceURLs returns the url(...) and @import targets of a CSS text,
// without data: URIs and bare fragments
func cssReferenceURLs(css string) []string {
	var urls []string
	for _, regex := range []*regexp.Regexp{cssURLRegex, cssImportRegex} {
		for _, match := range regex.FindAllStringSubmatch(css, -1) {
			if value := firstSubmatch(match); isCrawlableReference(value) {
				urls = append(urls, value)
			}
		}
	}
	return urls
}

// isCrawlableReference filters values that are not a URL to request
func isCrawlableReference(value string) bool {
	if value == "" || strings.HasPrefix(value, "#") {
		return false
	}
	lower := strings.ToLower(value)
	for _, scheme := range []string{"data:", "javascript:", "about:", "blob:", "mailto:", "tel:"} {
		if strings.HasPrefix(lower, scheme) {
			return false
		}
	}
	return true
}

// bodyCSSURLParser parses url(...) and @import references in style elements
// and style attributes
func bodyCSSURLParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("style").Each(func(i int, item *goquery.Selection) {
		for _, value := range cssReferenceURLs(item.Text()) {
			navigationRequests = append(navigationRequests, newDocumentRequest(value, "style", "url", resp))
		}
	})
	resp.Reader.Find("[style]").Each(func(i int, item *goquery.Selection) {
		style, _ := item.Attr("style")
		for _, value := range cssReferenceURLs(style) {
			navigationRequests = append(navigationRequests, newDocumentRequest(value, goquery.NodeName(item), "style", resp))
		}
	})
	return
}

// bodyEventHandlerParser parses the navigations inline event handlers make,
// such as onclick="location.href='/next'"
func bodyEventHandlerParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("*").Each(func(i int, item *goquery.Selection) {
		for _, attribute := range item.Nodes[0].Attr {
			if len(attribute.Key) < 3 || !strings.HasPrefix(attribute.Key, "on") {
				continue
			}
			for _, match := range handlerNavigationRegex.FindAllStringSubmatch(attribute.Val, -1) {
				if value := firstSubmatch(match); isCrawlableReference(value) {
					navigationRequests = append(navigationRequests, newDocumentRequest(value, goquery.NodeName(item), attribute.Key, resp))
				}
			}
		}
	})
	return
}

// socialMetaProperties are the meta properties whose content is a URL
var socialMetaProperties = map[string]struct{}{
	"og:url": {}, "og:image": {}, "og:image:url": {}, "og:image:secure_url": {},
	"og:video": {}, "og:video:url": {}, "og:video:secure_url": {},
	"og:audio": {}, "og:audio:url": {}, "og:audio:secure_url": {},
	"twitter:image": {}, "twitter:image:src": {}, "twitter:player": {}, "twitter:url": {},
}

// bodySocialMetaParser parses the URLs of Open Graph and Twitter card meta
// tags. Both property and name are used in the wild.
func bodySocialMetaParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("meta[content]").Each(func(i int, item *goquery.Selection) {
		key, _ := item.Attr("property")
		if key == "" {
			key, _ = item.Attr("name")
		}
		if _, ok := socialMetaProperties[strings.ToLower(strings.TrimSpace(key))]; !ok {
			return
		}
		content, _ := item.Attr("content")
		if content = strings.TrimSpace(content); isCrawlableReference(content) {
			navigationRequests = append(navigationRequests, newDocumentRequest(content, "meta", strings.ToLower(strings.TrimSpace(key)), resp))
		}
	})
	return
}
