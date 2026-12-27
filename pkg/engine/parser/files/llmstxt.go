package files

import (
	"context"
	"net/url"
	"regexp"
	"strings"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/retryablehttp-go"
)

// maxLLMsTxtSize caps how much of an llms.txt is read; the larger ones list a
// few thousand links in about a megabyte.
const maxLLMsTxtSize = 4 << 20

// llmsTxtLinkRegex matches a Markdown link, [text](url) or [text](<url> "title"),
// whose URL may hold balanced parentheses, as /wiki/Foo_(bar) does.
var llmsTxtLinkRegex = regexp.MustCompile(`\[[^\]\n]*\]\(\s*<?((?:[^\s<>()]|\([^\s<>()]*\))+)>?(?:\s+"[^"\n]*")?\s*\)`)

// htmlDocumentRegex matches the start of an HTML page, which a site without the
// file often answers with, after an optional byte order mark; Markdown can
// hold HTML comments and inline tags.
var htmlDocumentRegex = regexp.MustCompile(`(?i)^\x{FEFF}?\s*(?:<\?xml[^>]*\?>\s*)?(?:<!--[\s\S]*?-->\s*)*<(?:!doctype\s+html|html|head|body)[\s>]`)

// llmsTxtCrawler reads the /llms.txt a site publishes for language models: a
// Markdown index of its pages, often pointing at Markdown copies of them that
// nothing else on the site links to.
type llmsTxtCrawler struct {
	httpclient  *retryablehttp.Client
	scope       ScopeValidator
	maxBodySize int
	hooks       *requestHooks
	limit       *requestLimit
	cache       *bodyCache
}

// Visit fetches /llms.txt at the origin of URL and returns a request for every
// link it lists.
func (l *llmsTxtCrawler) Visit(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	file, err := fetchRootFile(ctx, l.httpclient, l.scope, l.hooks, l.limit, l.cache, URL, "/llms.txt", sizeLimit(l.maxBodySize, maxLLMsTxtSize))
	if err != nil || file == nil {
		return nil, err
	}
	if htmlDocumentRegex.Match(file.body) {
		return nil, nil
	}
	for _, link := range llmsTxtLinks(string(file.body)) {
		navigationRequests = append(navigationRequests, file.request(link, "llmstxt"))
	}
	return navigationRequests, nil
}

// llmsTxtLinks returns the link targets of a Markdown document, once each,
// leaving out in-page anchors and links with a scheme other than http(s).
func llmsTxtLinks(body string) []string {
	var links []string
	seen := map[string]bool{}
	for _, match := range llmsTxtLinkRegex.FindAllStringSubmatch(body, -1) {
		link := match[1]
		u, err := url.Parse(link)
		if err != nil || seen[link] || strings.HasPrefix(link, "#") || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		seen[link] = true
		links = append(links, link)
	}
	return links
}
