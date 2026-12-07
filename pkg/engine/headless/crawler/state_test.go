package crawler

import (
	"strings"
	"testing"

	"github.com/pkg/errors"
	"github.com/projectdiscovery/katana/pkg/engine/headless/crawler/normalizer/simhash"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/assert"
)

func TestPageFingerprint_Stability(t *testing.T) {

}

func TestPageFingerprint(t *testing.T) {
	tests := []struct {
		name        string
		html1       string
		html2       string
		shouldMatch bool
	}{
		{
			name: "same page different dynamic content",
			html1: `
                <html>
                    <head><title>Home</title></head>
                    <body>
                        <h2>Welcome John!</h2>
                        <nav>
                            <a href="/home">Home</a>
                            <a href="/profile">Profile</a>
                        </nav>
                    </body>
                </html>`,
			html2: `
                <html>
                    <head><title>Home</title></head>
                    <body>
                        <h2>Welcome Jane!</h2>
                        <nav>
                            <a href="/home">Home</a>
                            <a href="/profile">Profile</a>
                        </nav>
                    </body>
                </html>`,
			shouldMatch: true,
		},
		{
			name: "same form different values",
			html1: `
                <form action="/login" method="post">
                    <input type="text" name="username" value="user1"/>
                    <input type="password" name="password" value="pass1"/>
                </form>`,
			html2: `
                <form action="/login" method="post">
                    <input type="text" name="username" value="user2"/>
                    <input type="password" name="password" value="pass2"/>
                </form>`,
			shouldMatch: true,
		},
		{
			name: "different error messages",
			html1: `
                <div class="alert">Invalid password</div>`,
			html2: `
                <div class="alert">Account locked</div>`,
			shouldMatch: true,
		},
		{
			name: "different page structure",
			html1: `
                <div><h1>Page 1</h1><p>Content</p></div>`,
			html2: `
                <div><h2>Page 1</h2><div>Content</div></div>`,
			shouldMatch: false,
		},
	}

	getHash := func(html string) (string, error) {
		strippedDOM, err := getStrippedDOM(html)
		if err != nil {
			return "", errors.Wrap(err, "could not get stripped dom")
		}
		// Get sha256 hash of the stripped dom
		return sha256Hash(strippedDOM), nil
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hash1, err := getHash(tt.html1)
			assert.NoError(t, err)

			hash2, err := getHash(tt.html2)
			assert.NoError(t, err)

			if tt.shouldMatch {
				assert.Equal(t, hash1, hash2)
			} else {
				assert.NotEqual(t, hash1, hash2)
			}
		})
	}
}

func TestSimHashSimilarity(t *testing.T) {
	tests := []struct {
		name      string
		html1     string
		html2     string
		threshold uint8
		similar   bool
	}{
		{
			name:      "identical pages",
			html1:     `<html><body><h1>Hello World</h1><p>Content here</p></body></html>`,
			html2:     `<html><body><h1>Hello World</h1><p>Content here</p></body></html>`,
			threshold: 4,
			similar:   true,
		},
		{
			name:      "pages with minor changes",
			html1:     `<html><body><h1>Hello World</h1><p>Content here</p><span>Time: 12:00</span></body></html>`,
			html2:     `<html><body><h1>Hello World</h1><p>Content here</p><span>Time: 12:01</span></body></html>`,
			threshold: 4,
			similar:   true,
		},
		{
			name:      "pages with different content",
			html1:     `<html><body><h1>Hello World</h1><p>Content here</p></body></html>`,
			html2:     `<html><body><h1>Goodbye World</h1><p>Different content</p><div>Extra stuff</div></body></html>`,
			threshold: 4,
			similar:   false,
		},
		{
			name:      "pages with dynamic IDs",
			html1:     `<html><body><div id="content-12345"><h1>Hello</h1></div></body></html>`,
			html2:     `<html><body><div id="content-67890"><h1>Hello</h1></div></body></html>`,
			threshold: 4,
			similar:   true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Normalize and compute SimHash
			norm1, err := domNormalizer.Apply(tt.html1)
			if err != nil {
				t.Fatalf("Failed to normalize html1: %v", err)
			}

			norm2, err := domNormalizer.Apply(tt.html2)
			if err != nil {
				t.Fatalf("Failed to normalize html2: %v", err)
			}

			hash1 := simhash.Fingerprint(strings.NewReader(norm1), 3)
			hash2 := simhash.Fingerprint(strings.NewReader(norm2), 3)

			distance := simhash.Distance(hash1, hash2)
			isSimilar := distance <= tt.threshold

			if isSimilar != tt.similar {
				t.Errorf("Expected similar=%v, got similar=%v (distance=%d)", tt.similar, isSimilar, distance)
				t.Logf("Hash1: %064b", hash1)
				t.Logf("Hash2: %064b", hash2)
				t.Logf("Normalized HTML1:\n%s", norm1)
				t.Logf("Normalized HTML2:\n%s", norm2)
			}
		})
	}
}

func TestStateIDSeparatesURLs(t *testing.T) {
	dom, err := getStrippedDOM(`<html><body><a href="/c.html">go</a></body></html>`)
	if !assert.NoError(t, err) {
		return
	}
	other, err := getStrippedDOM(`<html><body><a href="/">back</a></body></html>`)
	if !assert.NoError(t, err) {
		return
	}
	assert.Equal(t, dom, other, "pages that share a template must have the same stripped DOM")

	assert.NotEqual(t, stateID("https://example.com/a.html", dom), stateID("https://example.com/b.html", other))
	assert.Equal(t, stateID("https://example.com/a.html", dom), stateID("https://example.com/a.html#top", dom))
	assert.NotEqual(t, emptyPageHash, stateID("", ""))
}

func TestSameStateURL(t *testing.T) {
	assert.False(t, sameStateURL("https://example.com/a?x=1", "https://example.com/a?x=2"))
	assert.True(t, sameStateURL("https://example.com/a?x=1", "https://example.com/a?x=1#f"))
	assert.False(t, sameStateURL("https://example.com/a.html", "https://example.com/b.html"))
	assert.False(t, sameStateURL("https://example.com/a", "https://other.com/a"))
}

func TestElementShortcutStateID(t *testing.T) {
	origin := &types.PageState{URL: "https://example.com/edit?id=1", UniqueID: "origin"}
	const currentHash = "current"
	tests := []struct {
		name              string
		currentURL        string
		currentStateKnown bool
		want              string
	}{
		{name: "same state URL", currentURL: origin.URL + "#f", want: origin.UniqueID},
		{name: "different query", currentURL: "https://example.com/edit?id=2", currentStateKnown: true, want: currentHash},
		{name: "different path", currentURL: "https://example.com/view?id=1", currentStateKnown: true, want: currentHash},
		{name: "unknown state", currentURL: "https://example.com/edit?id=2"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, elementShortcutStateID(tt.currentURL, currentHash, origin, tt.currentStateKnown))
		})
	}
}

func TestIsElementMatchHref(t *testing.T) {
	link := func(rawHref, resolvedHref string) *types.HTMLElement {
		return &types.HTMLElement{TagName: "a", TextContent: "go", Attributes: map[string]string{"href": rawHref}, Href: resolvedHref}
	}
	assert.True(t, isElementMatch(link("/c.html", "https://example.com/c.html"), link("/c.html", "https://example.com/c.html")))
	assert.False(t, isElementMatch(link("/", "https://example.com/"), link("/c.html", "https://example.com/c.html")), "same tag and text but another target is another element")
	const resolvedHref = "https://example.com/travel_2/index.html"
	assert.True(t, isElementMatch(link("travel_2/index.html", resolvedHref), link("../travel_2/index.html", resolvedHref)))
	assert.True(t, isElementMatch(&types.HTMLElement{TagName: "button", TextContent: "ok"}, &types.HTMLElement{TagName: "button", TextContent: "ok"}))
}
