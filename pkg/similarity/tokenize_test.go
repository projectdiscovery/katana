package similarity

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNormalize_ChineseTextHasSignal checks that a page written without spaces
// between words still produces enough tokens to be compared. A whole sentence
// used to be one token, which the shingle stage never saw, so every Chinese or
// Japanese page was accepted unfiltered.
func TestNormalize_ChineseTextHasSignal(t *testing.T) {
	doc, ok := Normalize([]byte("<html><body><main>这是一个用于测试内容相似度的中文页面包含足够的文字数量来组成特征</main></body></html>"))
	require.True(t, ok, "a Chinese page produced no signal")
	require.GreaterOrEqual(t, len(doc.Tokens), minTokensForSimilarity)
}

func TestNormalize_JapaneseTextHasSignal(t *testing.T) {
	doc, ok := Normalize([]byte("<html><body><main>これは内容の類似度をテストするための日本語のページで十分な文字数を含んでいます</main></body></html>"))
	require.True(t, ok, "a Japanese page produced no signal")
	require.GreaterOrEqual(t, len(doc.Tokens), minTokensForSimilarity)
}

// TestSimHash_ChinesePagesCluster checks that two Chinese pages that differ in a
// word are closer than an unrelated one, which is what the filter needs.
func TestSimHash_ChinesePagesCluster(t *testing.T) {
	base, ok := Normalize([]byte("<html><body><main>本页面介绍如何使用内容相似度过滤重复的网页并且给出详细的说明和示例代码</main></body></html>"))
	require.True(t, ok)
	edited, ok := Normalize([]byte("<html><body><main>本页面介绍如何使用内容相似度过滤重复的网页并且给出详细的说明和示例程序</main></body></html>"))
	require.True(t, ok)
	unrelated, ok := Normalize([]byte("<html><body><main>今天天气很好我们一起去公园散步并且带上了食物和饮料享受阳光</main></body></html>"))
	require.True(t, ok)

	a := SimHash64(base.Shingles)
	b := SimHash64(edited.Shingles)
	c := SimHash64(unrelated.Shingles)
	require.Less(t, HammingDistance(a, b), HammingDistance(a, c), "an edited page should be closer than an unrelated one")
}

// TestTokenize_DropsSingleRuneTokens checks the two-rune floor counts runes, so
// a single Latin letter is dropped while a two-rune word is kept.
func TestTokenize_DropsSingleRuneTokens(t *testing.T) {
	require.Equal(t, []string{"bb", "ccc"}, tokenize("a bb ccc"))
}

// TestTokenize_MixedScripts checks that a run of unsegmented characters is
// compared in pairs next to the words around it.
func TestTokenize_MixedScripts(t *testing.T) {
	tokens := tokenize("API 接口测试 docs")
	require.Contains(t, tokens, "api")
	require.Contains(t, tokens, "接口")
	require.Contains(t, tokens, "口测")
	require.Contains(t, tokens, "测试")
	require.Contains(t, tokens, "docs")
}

// TestNormalize_KanaWithSoundMarksHasSignal checks that a kana word with a
// prolonged sound mark is one run: the mark belongs to no script of its own, so
// a run cut at it left single characters that were dropped.
func TestNormalize_KanaWithSoundMarksHasSignal(t *testing.T) {
	doc, ok := Normalize([]byte("<html><body><main>コーヒー ケーキ ビール チーズ ソース</main></body></html>"))
	require.True(t, ok, "kana words with sound marks produced no signal")
	require.GreaterOrEqual(t, len(doc.Tokens), minTokensForSimilarity)
	require.Contains(t, doc.Tokens, "コー")
}

// TestTokenize_KeepsCombiningMarksInWord checks that a vowel sign or virama
// stays in the word it follows, so a Devanagari or Tamil word is one token
// instead of single consonants dropped by the rune floor.
func TestTokenize_KeepsCombiningMarksInWord(t *testing.T) {
	require.Equal(t, []string{"हिन्दी", "भारत", "की", "राजभाषा", "है"}, tokenize("हिन्दी भारत की राजभाषा है"))
	require.Equal(t, []string{"தமிழ்", "மொழி"}, tokenize("தமிழ் மொழி"))
}

// TestNormalize_ThaiTextHasSignal checks that Thai, also written without
// spaces between words, is compared in pairs like Han and kana.
func TestNormalize_ThaiTextHasSignal(t *testing.T) {
	doc, ok := Normalize([]byte("<html><body><main>ภาษาไทยเป็นภาษาราชการของประเทศไทย</main></body></html>"))
	require.True(t, ok, "a Thai page produced no signal")
	require.GreaterOrEqual(t, len(doc.Tokens), minTokensForSimilarity)
}

// TestTokenize_HalfWidthVoicedMarks checks that a half-width voiced sound mark
// stays in its kana run like the prolonged sound mark.
func TestTokenize_HalfWidthVoicedMarks(t *testing.T) {
	require.Equal(t, []string{"ｶﾞ", "ﾞｲ", "ｲﾄ", "ﾄﾞ"}, tokenize("ｶﾞｲﾄﾞ"))
}

// TestTokenize_SingleRuneFloor checks the floor counts runes: a one-rune word
// of a multi-byte script and a lone Han or kana character are dropped.
func TestTokenize_SingleRuneFloor(t *testing.T) {
	require.Equal(t, []string{"bb", "ccc"}, tokenize("à bb ccc"))
	require.Equal(t, []string{"api", "docs"}, tokenize("API の docs"))
}
