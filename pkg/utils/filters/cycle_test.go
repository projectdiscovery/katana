package filters

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"

	stringsutil "github.com/projectdiscovery/utils/strings"
	"github.com/stretchr/testify/require"
)

// repeatedBlockURL is a url whose path is one block repeated until the url is
// about size bytes long: the shape of a crawl that follows the same link over
// and over.
func repeatedBlockURL(block string, size int) string {
	var b strings.Builder
	b.WriteString("https://example.com/")
	for b.Len() < size {
		b.WriteString(block)
	}
	return b.String()
}

// countedURL is a url that appends a counter to the same piece, the other shape
// a crawl loop takes.
func countedURL(count int) string {
	var b strings.Builder
	b.WriteString("https://example.com/")
	for i := 0; i < count; i++ {
		b.WriteString("abcdefghijk")
		b.WriteString(string(rune('0' + i%10)))
		b.WriteString("/")
	}
	return b.String()
}

// uniqueURL is a url of about size bytes whose windows do not repeat: the path
// is drawn from a fixed alphabet with a fixed seed, so the url is the same on
// every run and still has the character mix of a real query string.
func uniqueURL(size int) string {
	random := rand.New(rand.NewSource(7))
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	b.WriteString("https://example.com/search?")
	for b.Len() < size {
		b.WriteByte(alphabet[random.Intn(len(alphabet))])
	}
	return b.String()
}

// A url that repeats one block is a cycle, whatever its length: this is the
// shape the longest-repeated-sequence scan missed, because the longest repeated
// sequence of a long repeated url occurs only a few times.
func TestIsCycleDetectsRepeatedBlock(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	for _, size := range []int{200, 500, 1200, 2400, 4000} {
		url := repeatedBlockURL("abcdefghijk/", size)
		require.True(t, filter.IsCycle(url), "a %d byte url repeating one block is a cycle", len(url))
	}

	// the same, with a block long enough to look like a path segment
	require.True(t, filter.IsCycle(repeatedBlockURL("product/list?page=2&", 2000)))
}

// A url that appends a counter to the same piece is a cycle when the piece is
// its longest repeat, as it was before: the shape is also a parameter listed
// with ten values, so the longest repeating sequence still decides it.
func TestIsCycleDetectsCountedURL(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	require.True(t, filter.IsCycle(countedURL(10)))
}

// A url that repeats nothing is not a cycle, at any length.
func TestIsCycleKeepsUniqueURLs(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	for _, size := range []int{20, 100, 1000, 4000} {
		require.False(t, filter.IsCycle(uniqueURL(size)), "a %d byte url that repeats nothing is not a cycle", size)
	}

	for _, url := range []string{
		"",
		"https://example.com/",
		"https://example.com/a/b/c",
		"https://example.com/?a=1&b=2",
	} {
		require.False(t, filter.IsCycle(url), "url %q", url)
	}
}

// The randomized urls of a small alphabet repeat short pieces by chance, and
// the ones built from a repeated block repeat it a random number of times, so
// they exercise both the window count and the block check against a reference
// that uses neither the rolling hash nor the period the scan picks.
func TestIsCycleMatchesWindowCount(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	random := rand.New(rand.NewSource(11))
	alphabets := []string{"ab", "abc", "ab/", "abcdefghij", "0123456789abcdef"}
	randomString := func(alphabet string, size int) string {
		var b strings.Builder
		for b.Len() < size {
			b.WriteByte(alphabet[random.Intn(len(alphabet))])
		}
		return b.String()
	}
	for i := 0; i < 600; i++ {
		alphabet := alphabets[random.Intn(len(alphabets))]
		url := randomString(alphabet, 20+random.Intn(400))
		if i%2 == 1 {
			block := randomString(alphabet, 1+random.Intn(30))
			url = randomString(alphabet, random.Intn(20)) +
				strings.Repeat(block, 5+random.Intn(20)) +
				randomString(alphabet, random.Intn(20))
		}
		require.Equal(t, cycleReference(url), filter.IsCycle(url), "url %q", url)
	}
}

// cycleReference is IsCycle written plainly: a block repeated back to back, or
// the longest repeating sequence check on a url short enough for it.
func cycleReference(url string) bool {
	if len(url) > MaxChromeURLLength {
		return true
	}
	for period := 1; period < len(url); period++ {
		run := 0
		for i := period; i < len(url); i++ {
			if url[i] != url[i-period] {
				run = 0
				continue
			}
			run++
			if run >= cycleGramLength && run+period >= MaxSequenceCount*max(period, cycleGramLength) {
				return true
			}
		}
	}
	if len(url) > maxSequenceScanLength {
		return false
	}
	sequence := stringsutil.LongestRepeatingSequence(url)
	return sequence.Count >= MaxSequenceCount && len(sequence.Sequence) > MinSequenceLength
}

// windowCountReference counts the disjoint windows of the url without the
// rolling hash.
func windowCountReference(url string) bool {
	counts := make(map[string]int)
	ends := make(map[string]int)
	for i := 0; i+cycleGramLength <= len(url); i++ {
		window := url[i : i+cycleGramLength]
		if end, ok := ends[window]; ok && i < end {
			continue
		}
		ends[window] = i + cycleGramLength
		counts[window]++
		if counts[window] >= MaxSequenceCount {
			return true
		}
	}
	return false
}

func TestHasRepeatedGram(t *testing.T) {
	// shorter than one window
	require.False(t, hasRepeatedGram("short"))
	// a window repeated MaxSequenceCount times
	require.True(t, hasRepeatedGram(strings.Repeat("abcdefghijk", MaxSequenceCount)))
	// one repetition less than the limit
	require.False(t, hasRepeatedGram(strings.Repeat("abcdefghijk", MaxSequenceCount-1)))
	// a window ten bytes long is too short to start a cycle
	require.False(t, hasRepeatedGram(strings.Repeat("abcdefghij", MaxSequenceCount)))
	// a url of distinct windows
	require.False(t, hasRepeatedGram(uniqueURL(4000)))
	// a run of one byte holds overlapping windows, not ten copies of one
	require.False(t, hasRepeatedGram(strings.Repeat("0", 40)))
	require.False(t, hasRepeatedGram(strings.Repeat("0", MaxSequenceCount*cycleGramLength-1)))
	// a run of one byte is a padded value, not a repeated sequence: every
	// window in it recurs at period one, and a base64 of a zero-filled buffer
	// would otherwise be dropped as a cycle though main crawls it.
	require.False(t, hasRepeatedGram(strings.Repeat("0", MaxSequenceCount*cycleGramLength)))
	// a block shorter than a window still repeats a window without overlap
	require.True(t, hasRepeatedGram(strings.Repeat("abc/", 40)))
}

// A run of one byte is not a loop: an all-zero address or a padded id repeats
// an eleven byte window only by overlapping it.
func TestIsCycleKeepsRunsOfOneByte(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	for _, url := range []string{
		"https://etherscan.io/address/0x0000000000000000000000000000000000000000",
		"https://example.com/search?q=" + strings.Repeat("A", 24) + "x",
		"https://example.com/tx/0x" + strings.Repeat("0", 64),
	} {
		require.False(t, filter.IsCycle(url), "url %q", url)
	}
}

// A parameter named again with a new value each time is a filter or a list of
// ids, not a loop: the values break the repeat. These are crawled as before.
func TestIsCycleKeepsRepeatedParameters(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	colours := []string{"red", "blue", "green", "black", "white", "yellow", "purple", "orange", "brown", "grey"}
	var colour, category, product, facet strings.Builder
	colour.WriteString("https://shop.example.com/s?q=shoes")
	category.WriteString("https://shop.example.com/c?x=1")
	product.WriteString("https://example.com/list?")
	facet.WriteString("https://shop.example.com/c?")
	for i := 0; i < 10; i++ {
		fmt.Fprintf(&colour, "&color%%5B%%5D=%s", colours[i])
		fmt.Fprintf(&category, "&category_id=%d", i+1)
		fmt.Fprintf(&product, "product_id=%d&", 100+i)
		fmt.Fprintf(&facet, "&filter[category]=%d", i+1)
	}
	for _, url := range []string{colour.String(), category.String(), product.String(), facet.String()} {
		require.False(t, filter.IsCycle(url), "url %q", url)
	}
}

// The window count agrees with a plain count of disjoint windows.
func TestHasRepeatedGramMatchesWindowCount(t *testing.T) {
	random := rand.New(rand.NewSource(13))
	for i := 0; i < 300; i++ {
		var b strings.Builder
		size := 20 + random.Intn(400)
		for b.Len() < size {
			b.WriteByte("ab/"[random.Intn(3)])
		}
		require.Equal(t, windowCountReference(b.String()), hasRepeatedGram(b.String()), "url %q", b.String())
	}
}

func TestRepeatsBlock(t *testing.T) {
	require.True(t, repeatsBlock(strings.Repeat("abcdefghijk", MaxSequenceCount)))
	require.False(t, repeatsBlock(strings.Repeat("abcdefghijk", MaxSequenceCount-1)))
	// a block with a run of one byte inside it: the run hides the period in the
	// first copy, so the repeat is counted from the second
	require.True(t, repeatsBlock("x"+strings.Repeat("aaaaaaaaaaaaab/", MaxSequenceCount+1)))
	// the same piece with a counter after it repeats no block
	require.False(t, repeatsBlock(strings.TrimPrefix(countedURL(12), "https://example.com/")))
}

// The urls the crawl meets are mostly not cycles, and the check runs on every
// url the crawl discovers.
func BenchmarkIsCycleNonCyclic4K(b *testing.B) {
	filter, err := NewSimple()
	require.NoError(b, err)
	b.Cleanup(filter.Close)
	url := uniqueURL(4000)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if filter.IsCycle(url) {
			b.Fatal("url reported as a cycle")
		}
	}
}

func BenchmarkIsCycleCyclic4K(b *testing.B) {
	filter, err := NewSimple()
	require.NoError(b, err)
	b.Cleanup(filter.Close)
	url := repeatedBlockURL("abcdefghijk/", 4000)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !filter.IsCycle(url) {
			b.Fatal("url not reported as a cycle")
		}
	}
}

// BenchmarkWindowCountReference4K is the counting without the rolling hash, for
// the comparison.
func BenchmarkWindowCountReference4K(b *testing.B) {
	url := uniqueURL(4000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if windowCountReference(url) {
			b.Fatal("url reported as a cycle")
		}
	}
}

// A url is checked whole whatever its length: the bound the quadratic scan
// needed is gone, so a loop is caught past it too.
func TestIsCycleDetectsLongRepeatedBlock(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	for _, size := range []int{5 * 1024, 64 * 1024, 200 * 1024} {
		url := repeatedBlockURL("abcdefghijk/", size)
		require.True(t, filter.IsCycle(url), "a %d byte url repeating one block is a cycle", len(url))
	}
}

// The table that counts the windows is bounded, so a url close to Chrome's own
// limit costs a few megabytes and not one entry per window.
func TestIsCycleLongUniqueURL(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	url := uniqueURL(1024 * 1024)
	require.False(t, filter.IsCycle(url), "a one megabyte url that repeats nothing is not a cycle")
}

func BenchmarkIsCycleUnique1M(b *testing.B) {
	filter, err := NewSimple()
	require.NoError(b, err)
	b.Cleanup(filter.Close)
	url := uniqueURL(1024 * 1024)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if filter.IsCycle(url) {
			b.Fatal("url reported as a cycle")
		}
	}
}

// a block that repeats from the start of the path is a cycle at exactly the
// number of copies it needs, even when the block holds a short repeat of its
// own that starts the scan's run before the block period is known
func TestIsCycleCountsAnExactNumberOfCopies(t *testing.T) {
	var block strings.Builder
	block.WriteString(strings.Repeat("a", 13))
	for i := 0; i < 128; i++ {
		fmt.Fprintf(&block, "%03x/", i)
	}
	url := "https://example.com/x" + strings.Repeat(block.String(), MaxSequenceCount)

	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	require.True(t, filter.IsCycle(url), "a url repeating one block exactly %d times is a cycle", MaxSequenceCount)
}

// the block result stands on its own: a window that recurs at the period of a
// block is not a window counted ten times without overlap
func TestHasRepeatedGramDoesNotFollowABlockResult(t *testing.T) {
	require.True(t, repeatsBlock(strings.Repeat("abc", 37)))
	require.False(t, hasRepeatedGram(strings.Repeat("abc", 37)))
}

// a url that holds one byte repeated is a padded value, not a crawl loop. main
// crawled these, and a padded parameter - base64 of a zero-filled buffer, a
// long filler run - is a legitimate url.
func TestPaddedValueIsNotACycle(t *testing.T) {
	for name, url := range map[string]string{
		"identical-bytes": "https://example.com/x" + strings.Repeat("a", MaxSequenceCount*cycleGramLength),
		"base64-padding":  "https://example.com/?q=" + strings.Repeat("A", 176),
		"longer-run":      "https://example.com/x" + strings.Repeat("/", 400),
	} {
		t.Run(name, func(t *testing.T) {
			filter, err := NewSimple()
			require.NoError(t, err)
			t.Cleanup(filter.Close)
			require.False(t, filter.IsCycle(url), "a padded value was dropped as a cycle")
		})
	}
}

// the block result and the window count agree on a loop that is not padded
func TestLoopWithAVariedBlockIsStillACycle(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	require.True(t, filter.IsCycle("https://example.com/"+strings.Repeat("subdir/page/", MaxSequenceCount+2)), "a repeated directory is a cycle")
}

// padding is written percent-encoded as often as plainly: a parameter padded
// with "%00" is a run of one byte once it is decoded, and main crawled it.
func TestPercentEncodedPaddingIsNotACycle(t *testing.T) {
	for name, url := range map[string]string{
		"percent-zero":  "https://example.com/?q=" + strings.Repeat("%00", 40),
		"percent-slash": "https://example.com/x" + strings.Repeat("%2F", 40),
	} {
		t.Run(name, func(t *testing.T) {
			filter, err := NewSimple()
			require.NoError(t, err)
			t.Cleanup(filter.Close)
			require.False(t, filter.IsCycle(url), "percent-encoded padding was dropped as a cycle")
		})
	}
}

// the exemption is for one byte repeated, not for anything percent-encoded: a
// block of different escaped bytes that repeats is still a cycle.
func TestPercentEncodedVarietyIsStillACycle(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	url := "https://example.com/" + strings.Repeat("%41%42%43%44%45%46%47%48%49%4A%4B%4C", MaxSequenceCount+2)
	require.True(t, filter.IsCycle(url), "a repeated block of different escaped bytes was not caught")
}

// a query that repeats one name=value pair is a url the crawl walked into on
// purpose, such as a cart with many lines of the same quantity, not a loop
func TestIsCycleKeepsARepeatedQueryParameter(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	url := "https://shop.example.com/cart?x=1" + strings.Repeat("&qty[]=1", 14)
	require.False(t, filter.IsCycle(url))
}

// a query that alternates the values of one name is a loop, not a list of the
// same line, and is still called a cycle however long the url is
func TestIsCycleDetectsAnAlternatingQueryValue(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	url := "https://shop.example.com/cart?x=1" + strings.Repeat("&a=1&a=2", 400)
	require.True(t, filter.IsCycle(url))
}

// a value that repeats a short unit is data the crawl was sent to, not a loop,
// and a list that ends with a trailing separator is still a list
func TestIsCycleKeepsValuesAndLists(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	require.False(t, filter.IsCycle("https://example.com/chart?d="+strings.Repeat("0,", 60)))
	require.False(t, filter.IsCycle("https://example.com/?q="+strings.Repeat("%C2%A0", 19)))
	require.False(t, filter.IsCycle("https://shop.example.com/cart?"+strings.Repeat("qty[]=1&", 14)))
}

// a long query of repeated pairs is decided once, so one url cannot hold a
// crawl worker while the scan re-reads the run at every byte
func TestIsCycleStopsReadingTheRunOnceTheBlockIsFound(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	url := "https://target/?" + strings.Repeat("a=1&", 50000)
	require.False(t, filter.IsCycle(url))
}

// a long run of raw '%' is scanned once: widening the window walked back over
// the whole run at every byte, which took a minute for one link
func TestIsCycleStaysLinearOnALongRunOfPercents(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	url := "https://example.com/?q=" + strings.Repeat("%", 1<<20)
	start := time.Now()
	_ = filter.IsCycle(url)
	require.Less(t, time.Since(start), 2*time.Second, "a run of percents took longer than a linear scan")
}

// a directory loop that encodes its slashes is still a loop
func TestIsCycleDetectsAnEncodedDirectoryLoop(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	require.True(t, filter.IsCycle("https://example.com/index.php?dir="+strings.Repeat("subfolder%2F", 20)))
}

// a list of identical pairs followed by a different pair is still a list
func TestIsCycleKeepsAListFollowedByAnotherPair(t *testing.T) {
	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)

	url := "https://shop.example.com/cart?x=1" + strings.Repeat("&qty[]=1", 13) + "&qty[]=2&coupon=x"
	require.False(t, filter.IsCycle(url))
}

// a url whose first part is all distinct fills the table, and a repeat that
// starts after that still has to be counted: a page can link a long unique
// query and then follow the same directory
func TestIsCycleSeesARepeatPastTheTable(t *testing.T) {
	var b strings.Builder
	b.WriteString("https://example.com/")
	for i := 0; b.Len() < 80*1024; i++ {
		fmt.Fprintf(&b, "%06x/", i)
	}
	b.WriteString(strings.Repeat("abcdefghijk/", MaxSequenceCount+2))

	filter, err := NewSimple()
	require.NoError(t, err)
	t.Cleanup(filter.Close)
	require.True(t, filter.IsCycle(b.String()), "a repeat that starts past the window table was not seen")
}
