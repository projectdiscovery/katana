package parser

import (
	"strings"

	"github.com/projectdiscovery/katana/pkg/navigation"
)

// cssStyleSheetParser reads the url(...), @import and image-set() references of
// a stylesheet the crawl fetched. A browser requests those when it applies the
// sheet, and the references a page writes inline in a style element or a style
// attribute are read the same way, so a site that declares its endpoints in a
// linked stylesheet is otherwise crawled without them.
func cssStyleSheetParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	if resp == nil || resp.Resp == nil || resp.Resp.Request == nil || !isStyleSheetResponse(resp) {
		return nil
	}
	for _, value := range cssReferenceURLs(string(resp.Body)) {
		navigationRequests = append(navigationRequests, newDocumentRequest(value, "style", "stylesheet", resp))
	}
	return
}

// isStyleSheetResponse reports whether a response is a stylesheet: its path
// ends in .css, or its content type says text/css.
func isStyleSheetResponse(resp *navigation.Response) bool {
	if strings.HasSuffix(strings.ToLower(resp.Resp.Request.URL.Path), ".css") {
		return true
	}
	return strings.Contains(strings.ToLower(resp.Resp.Header.Get("Content-Type")), "text/css")
}
