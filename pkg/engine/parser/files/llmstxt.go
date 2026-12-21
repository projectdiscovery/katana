package files

import (
	"bytes"
	"context"
	"net/url"
	"regexp"
	"strings"

	"github.com/projectdiscovery/katana/pkg/navigation"
	"github.com/projectdiscovery/retryablehttp-go"
)

// maxLLMsTxtSize caps how much of an llms.txt is read; the larger ones list a
// few thousand links in well under a megabyte.
const maxLLMsTxtSize = 1 << 20

const (
	// link text: brackets nest one level deep, and an image can stand in for text
	markdownText = `(?:[^\[\]\n]|!\[[^\[\]\n]*\]\((?:[^()\n]|\([^()\n]*\))*\)|(?:\[[^\[\]\n]*\])+[^\[\](\n])*(?:\[[^\[\]\n]*\])*`
	// "title", 'title' or (title)
	markdownTitle = `(?:"[^"\n]*"|'[^'\n]*'|\([^()\n]*\))`
)

// llmsTxtLinkRegex matches a Markdown link, [text](url) or [text](<url> "title"),
// or the definition of a reference link, [label]: url "title". Parentheses in a
// url nest one level deep. A definition needs its line break, as a cut one would
// give a wrong url, and a footnote, [^1]: text, is not a definition.
var llmsTxtLinkRegex = regexp.MustCompile(
	`\[` + markdownText + `\]\(\s*<?((?:[^\s<>()]|\([^\s<>()]*\))+)>?(?:\s+` + markdownTitle + `)?\s*\)` +
		`|(?m:^[ \t]*\[[^\[\]\n^][^\[\]\n]*\]:[ \t]*(?:<([^\s<>\[\]]+)>|((?:[^\s<>()\[\]]|\([^\s<>()\[\]]*\))+))(?:[ \t]+` + markdownTitle + `)?[ \t]*\r?\n)`)

// llmsTxtCrawler reads the /llms.txt a site publishes for language models: a
// Markdown index of its pages, often pointing at Markdown copies of them that
// nothing else on the site links to.
type llmsTxtCrawler struct {
	httpclient  *retryablehttp.Client
	scope       ScopeValidator
	maxBodySize int
}

// Visit fetches /llms.txt at the origin of URL and returns a request for every
// link it lists.
func (l *llmsTxtCrawler) Visit(ctx context.Context, URL string) (navigationRequests []*navigation.Request, err error) {
	limit := sizeLimit(l.maxBodySize, maxLLMsTxtSize)
	// read one byte past the cap to tell whether the file was cut
	file, err := fetchRootFile(ctx, l.httpclient, l.scope, URL, "/llms.txt", limit+1)
	if err != nil || file == nil {
		return nil, err
	}
	// a site without the file often answers with its HTML 404 page
	if strings.Contains(strings.ToLower(file.resp.Header.Get("Content-Type")), "html") || bytes.HasPrefix(bytes.TrimSpace(file.body), []byte("<")) {
		return nil, nil
	}
	body := string(file.body)
	if len(body) <= limit {
		// the file is complete, so its last line is too
		body += "\n"
	}
	for _, link := range llmsTxtLinks(body) {
		navigationRequests = append(navigationRequests, file.request(link, "llmstxt"))
	}
	return navigationRequests, nil
}

// llmsTxtLinks returns the link targets of a Markdown document, once each,
// leaving out in-page anchors and links that are not web pages.
func llmsTxtLinks(body string) []string {
	var links []string
	seen := map[string]bool{}
	for _, match := range llmsTxtLinkRegex.FindAllStringSubmatch(body, -1) {
		link := match[1] + match[2] + match[3] // only one is set
		u, err := url.Parse(link)
		if err != nil || seen[link] || strings.HasPrefix(link, "#") || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		seen[link] = true
		links = append(links, link)
	}
	return links
}
