package parser

import (
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/katana/pkg/utils"
)

// lazyURLAttributes are the attributes lazy-loading scripts read the real
// resource URL from, in place of src.
var lazyURLAttributes = []string{"data-src", "data-original", "data-lazy-src", "data-lazy"}

// lazySrcsetAttributes are their srcset counterparts.
var lazySrcsetAttributes = []string{"data-srcset", "data-lazy-srcset"}

// bodyLazyResourceParser parses the URLs lazy-loading images and frames hold
// in data-src style attributes. The browser does not request them until a
// script copies them to src, so they are only found in the markup.
func bodyLazyResourceParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("img, source, iframe, video, audio").Each(func(i int, item *goquery.Selection) {
		tag := goquery.NodeName(item)
		for _, attribute := range lazyURLAttributes {
			if value, ok := item.Attr(attribute); ok {
				if value = strings.TrimSpace(value); looksLikeURLValue(value) && !strings.HasPrefix(value, "data:") {
					navigationRequests = append(navigationRequests, newDocumentRequest(value, tag, attribute, resp))
				}
			}
		}
		for _, attribute := range lazySrcsetAttributes {
			if value, ok := item.Attr(attribute); ok && strings.TrimSpace(value) != "" {
				for _, candidate := range utils.ParseSRCSetTag(value) {
					if !strings.HasPrefix(candidate, "data:") {
						navigationRequests = append(navigationRequests, newDocumentRequest(candidate, tag, attribute, resp))
					}
				}
			}
		}
	})
	return
}

// looksLikeURLValue reports whether an attribute value can be a URL. Lazy
// loading libraries also use data-lazy and data-original for flags and
// indexes ("true", "1"), which are not worth a request: a URL has a path
// separator, a dot, a query or a scheme, and is not a plain number.
func looksLikeURLValue(value string) bool {
	// a backslash separates the segments of a reference written on Windows,
	// which the resolver turns into a path separator
	if value == "" || !strings.ContainsAny(value, "/\\.:?") {
		return false
	}
	_, err := strconv.ParseFloat(value, 64)
	return err != nil
}

// bodyCiteTagParser parses the cite attribute of q, ins and del. The
// blockquote one is handled by bodyBlockquoteCiteTagParser.
func bodyCiteTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("q[cite], ins[cite], del[cite]").Each(func(i int, item *goquery.Selection) {
		if cite, ok := item.Attr("cite"); ok && strings.TrimSpace(cite) != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(cite, goquery.NodeName(item), "cite", resp))
		}
	})
	return
}

// bodySvgReferenceParser parses the references an inline SVG makes besides
// image, script and a (the last is covered by the anchor parser): use and
// feImage. The href is read with and without the xlink prefix.
func bodySvgReferenceParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("svg").Each(func(i int, svg *goquery.Selection) {
		svg.Find("*").Each(func(i int, item *goquery.Selection) {
			// element names keep their SVG case, so compare them lowercased
			if name := strings.ToLower(goquery.NodeName(item)); name != "use" && name != "feimage" {
				return
			}
			// x/net/html stores href and xlink:href with the same key and
			// different namespaces, and goquery's Attr returns the first of them
			seen := map[string]struct{}{}
			for _, attr := range item.Nodes[0].Attr {
				name := attr.Key
				switch {
				case attr.Key == "href" && attr.Namespace == "":
				case attr.Key == "href" && attr.Namespace == "xlink", attr.Key == "xlink:href":
					name = "xlink:href"
				default:
					continue
				}
				value := strings.TrimSpace(attr.Val)
				// a bare fragment points inside the document
				if value == "" || strings.HasPrefix(value, "#") || strings.HasPrefix(value, "data:") {
					continue
				}
				if _, dup := seen[name+"\x00"+value]; dup {
					continue
				}
				seen[name+"\x00"+value] = struct{}{}
				navigationRequests = append(navigationRequests, newDocumentRequest(value, "svg", goquery.NodeName(item)+"-"+name, resp))
			}
		})
	})
	return
}

// bodyBgsoundTagParser parses the legacy bgsound element.
func bodyBgsoundTagParser(resp *navigation.Response) (navigationRequests []*navigation.Request) {
	resp.Reader.Find("bgsound[src]").Each(func(i int, item *goquery.Selection) {
		if src, ok := item.Attr("src"); ok && strings.TrimSpace(src) != "" {
			navigationRequests = append(navigationRequests, newDocumentRequest(src, "bgsound", "src", resp))
		}
	})
	return
}
