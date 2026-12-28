package main

import (
	"fmt"
	"net/url"

	"github.com/projectdiscovery/katana/pkg/navigation"
)

func main() {
	base, _ := url.Parse("https://example.com/dir/page.html")
	refs := []string{
		"?q=1", "?", "#f", "//other/x", "/a/../b", "a/./b", "..", ".", "..%2f..%2fx",
		"https:/login", "x?y=%zz", "javascript:void(0)", "mailto:a@b", "tel:+1",
		"data:text/html,x", "http://EXAMPLE.com/A", "  /spaced  ", "/a b", "/a\\b",
		"/%2e%2e/x", "x:y", "/p?q=1#frag", "?a=1&a=2", "/a//b", "/./", "//example.com",
		"http://example.com:443/x", "HTTP://example.com/x", "/x?", "/x#", "?utm=1&b=2",
		"/caf\u00e9", "/caf%C3%A9", "/p?q=caf\u00e9", "\\\\host\\share", "/a%2fb",
	}
	for _, r := range refs {
		fmt.Printf("%-28q -> %q\n", r, navigation.ResolveReference(base, r))
	}
}
