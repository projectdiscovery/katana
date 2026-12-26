package filters

// cycleGramLength is the length of the shortest window that can start a
// sequence long enough to count as a cycle: the repeated sequence has to be
// longer than MinSequenceLength.
const cycleGramLength = MinSequenceLength + 1

// cycleGramBase is the multiplier of the rolling hash. It is the 64 bit FNV
// prime, which spreads short byte windows over the whole word.
const cycleGramBase uint64 = 1099511628211

// maxCycleWindows bounds the windows one url keeps counted. A url is checked
// whole whatever its length, and a url can be as long as Chrome's own limit,
// two megabytes, so the table has to stop growing somewhere. A loop repeats its
// block from the start, so the windows of the block are in the table long
// before it fills; past the bound only windows already counted are counted
// again, and the table stays a few megabytes.
const maxCycleWindows = 1 << 16

// hasRepeatedGram reports whether s holds some window of cycleGramLength bytes
// at least MaxSequenceCount times.
//
// This is the cycle test. A url that keeps finding new pages builds a path or a
// query by repeating a piece: the same directory over and over, or the same
// link with a counter appended. Both shapes repeat a window of this length at
// least MaxSequenceCount times, the second one with the counter after it, so
// counting windows finds them in one pass over the url instead of comparing
// every pair of positions.
//
// The windows are counted by a rolling hash, so a collision can report a repeat
// the url does not have. The window length is eleven bytes and the limit is ten
// occurrences, which a collision inside one url would have to reach: a url that
// trips it holds at least ten copies of an eleven byte piece either way.
func hasRepeatedGram(s string) bool {
	if len(s) < cycleGramLength {
		return false
	}

	// the weight of the byte leaving the window on each step, base^(L-1)
	var highPower uint64 = 1
	for i := 1; i < cycleGramLength; i++ {
		highPower *= cycleGramBase
	}

	var hash uint64
	for i := 0; i < cycleGramLength; i++ {
		hash = hash*cycleGramBase + uint64(s[i])
	}

	windowCount := len(s) - cycleGramLength + 1
	if windowCount > maxCycleWindows {
		windowCount = maxCycleWindows
	}
	counts := make(map[uint64]int, windowCount)
	counts[hash] = 1
	for i := cycleGramLength; i < len(s); i++ {
		hash = (hash-uint64(s[i-cycleGramLength])*highPower)*cycleGramBase + uint64(s[i])
		count, counted := counts[hash]
		if !counted && len(counts) >= maxCycleWindows {
			continue
		}
		count++
		if count >= MaxSequenceCount {
			return true
		}
		counts[hash] = count
	}
	return false
}
