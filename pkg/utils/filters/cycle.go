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

// gramCount is how often a window occurs without overlap, where the last
// counted occurrence ends, and where the latest occurrence starts.
type gramCount struct {
	count int
	end   int
	last  int
}

// hasRepeatedGram reports whether s holds some window of cycleGramLength bytes
// at least MaxSequenceCount times, counting only occurrences that do not
// overlap.
func hasRepeatedGram(s string) bool {
	_, repeated := scanGrams(s)
	return repeated
}

// repeatsBlock reports whether s repeats one block back to back at least
// MaxSequenceCount times, the block or the repeated part at least
// cycleGramLength bytes long.
func repeatsBlock(s string) bool {
	block, _ := scanGrams(s)
	return block
}

// scanGrams makes one pass over s and reports both repeatsBlock and
// hasRepeatedGram.
//
// A url that keeps following the same link repeats one block: the same
// directory over and over. Its windows recur at the period of the block, so
// once a window recurs the scan compares each byte with the byte one period
// back, and the run of equal bytes is the repeated part. A repeated parameter
// name with a different value each time does not repeat a block: the values
// break the run.
//
// The windows are counted by a rolling hash, so a collision can report a repeat
// the url does not have. A period is taken only after the bytes of the window
// match, so a collision does not start a run.
func scanGrams(s string) (block, repeated bool) {
	if len(s) < cycleGramLength {
		return false, false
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
	// a window is counted only when it does not overlap the last counted
	// occurrence of the same window, so a run of one byte is not ten copies
	counts := make(map[uint64]gramCount, windowCount)
	counts[hash] = gramCount{count: 1, end: cycleGramLength - 1}
	// period is the distance of the block being followed and run the bytes in a
	// row that equal the byte one period back
	period, run := 0, 0
	for i := cycleGramLength; i < len(s); i++ {
		hash = (hash-uint64(s[i-cycleGramLength])*highPower)*cycleGramBase + uint64(s[i])
		start := i - cycleGramLength + 1
		if period > 0 && s[i] == s[i-period] {
			run++
		} else {
			period, run = 0, 0
		}

		seen, known := counts[hash]
		if known {
			if period == 0 {
				distance := start - seen.last
				if s[start:i+1] == s[start-distance:i+1-distance] && !singleByteRun(s[start:i+1]) {
					period, run = distance, cycleGramLength
					// the bytes before the window that already equal the byte one
					// period back are part of the run. Adopting a period in the
					// middle of a block that repeats from the start would otherwise
					// throw them away, and a url holding exactly the number of
					// copies a cycle needs would end one period short of it.
					limit := MaxSequenceCount * max(period, cycleGramLength)
					for k := start - 1; k-distance >= 0 && run < limit && s[k] == s[k-distance]; k-- {
						run++
					}
				}
			}
			if i-seen.end >= cycleGramLength {
				seen.count++
				seen.end = i
				// A window of one repeated byte is a padded value - base64 of a
				// zero-filled buffer, a long filler run - not a loop the crawl
				// walked into, so it does not count as a repeated sequence.
				if seen.count >= MaxSequenceCount && !singleByteRun(s[start:start+cycleGramLength]) {
					repeated = true
				}
			}
		} else {
			seen = gramCount{count: 1, end: i}
		}
		if period > 0 && run+period >= MaxSequenceCount*max(period, cycleGramLength) {
			// the block is found, but the scan goes on: the windows after this
			// point are still counted, and the repeated-gram answer is the one
			// that count gives, not the block result
			block = true
		}
		if !known && len(counts) >= maxCycleWindows {
			continue
		}
		seen.last = start
		counts[hash] = seen
	}
	return block, repeated
}

// singleByteRun reports whether s is one byte repeated. A url that holds such a
// run - a padded parameter, a zero-filled buffer written as base64 - is not a
// cycle, though every window in it recurs at period one.
func singleByteRun(s string) bool {
	if s == "" {
		return true
	}
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return true
}
