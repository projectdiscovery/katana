package similarity

import (
	"bytes"
	"strings"
	"unicode"

	"github.com/PuerkitoBio/goquery"
)

const (
	minTokensForSimilarity = 5
	shingleSize            = 3
	// minTokenRunes is the shortest token worth comparing: a single letter
	// carries no meaning, and a single character of an unsegmented script is
	// already covered by the pair it belongs to.
	minTokenRunes = 2
)

// Document is normalized page content ready for similarity scoring.
type Document struct {
	Tokens   []string
	Shingles []string
}

// Normalize extracts comparable text features from a response body.
// HTML is stripped of scripts/styles/chrome; non-HTML is tokenized as plain text.
// ok is false when there is not enough signal for similarity scoring.
func Normalize(body []byte) (Document, bool) {
	text := extractText(body)
	tokens := tokenize(text)
	if len(tokens) < minTokensForSimilarity {
		return Document{}, false
	}
	return Document{
		Tokens:   tokens,
		Shingles: shingles(tokens, shingleSize),
	}, true
}

func extractText(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}

	looksHTML := bytes.Contains(bytes.ToLower(trimmed[:min(len(trimmed), 512)]), []byte("<html")) ||
		bytes.Contains(bytes.ToLower(trimmed[:min(len(trimmed), 512)]), []byte("<!doctype")) ||
		bytes.Contains(trimmed, []byte("<body")) ||
		bytes.Contains(trimmed, []byte("<div")) ||
		bytes.Contains(trimmed, []byte("<p"))

	if !looksHTML {
		return string(trimmed)
	}

	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(trimmed))
	if err != nil {
		return string(trimmed)
	}

	doc.Find("script, style, noscript, svg, template").Remove()

	root := doc.Find("main, [role=main]").First()
	if root.Length() == 0 {
		// Fall back to all articles when no main landmark exists so multi-article
		// index/pagination pages are compared on their full content.
		root = doc.Find("article")
	}
	if root.Length() == 0 {
		root = doc.Find("body")
	}
	if root.Length() == 0 {
		root = doc.Selection
	}
	root.Find("nav, header, footer, aside").Remove()
	return root.Text()
}

// tokenize splits text into comparable tokens.
//
// Text is split where a character is neither a letter nor a number, and a token
// shorter than minTokenRunes is dropped. A script that writes no spaces between
// words (Han, Hiragana, Katakana, Thai, Lao, Khmer, Myanmar) has no boundary to split on, and a whole
// sentence would be one token that the shingle stage never sees; a run of those
// characters is cut into overlapping pairs instead.
func tokenize(text string) []string {
	out := make([]string, 0, len(text)/4)
	var word []rune
	var previous rune
	flushWord := func() {
		if len(word) >= minTokenRunes {
			out = append(out, strings.ToLower(string(word)))
		}
		word = word[:0]
	}
	for _, r := range text {
		if isUnsegmented(r) {
			flushWord()
			if previous != 0 {
				out = append(out, string([]rune{previous, r}))
			}
			previous = r
			continue
		}
		previous = 0
		if unicode.IsLetter(r) || unicode.IsNumber(r) {
			word = append(word, r)
			continue
		}
		// A vowel sign or virama is a mark, not a letter, but it is part of
		// the word it follows: हिन्दी is one word, not four short pieces.
		if len(word) > 0 && unicode.In(r, unicode.Mn, unicode.Mc) {
			word = append(word, r)
			continue
		}
		flushWord()
	}
	flushWord()
	return out
}

// isUnsegmented reports whether a rune belongs to a script that does not
// separate words with spaces. The prolonged sound mark belongs to no script of
// its own but is part of the run it follows, so コーヒー stays one run instead of
// being cut into single characters around the mark; so are the voiced sound
// marks, combining or half-width.
func isUnsegmented(r rune) bool {
	switch r {
	case 'ー', 'ｰ', '\u3099', '\u309A', 'ﾞ', 'ﾟ':
		return true
	}
	return unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana,
		unicode.Thai, unicode.Lao, unicode.Khmer, unicode.Myanmar)
}

func shingles(tokens []string, n int) []string {
	if n <= 0 || len(tokens) < n {
		// Fall back to tokens so short docs still get a fingerprint.
		cp := make([]string, len(tokens))
		copy(cp, tokens)
		return cp
	}
	out := make([]string, 0, len(tokens)-n+1)
	for i := 0; i <= len(tokens)-n; i++ {
		out = append(out, strings.Join(tokens[i:i+n], " "))
	}
	return out
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
