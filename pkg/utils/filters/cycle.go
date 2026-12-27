package filters

import "strings"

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
	// the exemption of the current run is decided once: reading the whole run
	// again at every byte would make one long url cost more than the crawl
	runChecked, runExempt := false, false
	// the query starts once in a url, and the block rule asks about it for every
	// window past the threshold: searching the whole url there would make the
	// scan quadratic
	query := strings.IndexByte(s, '?')
	for i := cycleGramLength; i < len(s); i++ {
		hash = (hash-uint64(s[i-cycleGramLength])*highPower)*cycleGramBase + uint64(s[i])
		start := i - cycleGramLength + 1
		if period > 0 && s[i] == s[i-period] {
			run++
		} else {
			period, run = 0, 0
			runChecked, runExempt = false, false
		}

		seen, known := counts[hash]
		// the table is keyed by a hash, so a bucket is read as a repeat of its
		// window only when the bytes are the same: crafted windows can share one
		// hash, and counting them together would report a cycle the url does not
		// have.
		if known && s[seen.end-cycleGramLength+1:seen.end+1] != s[start:i+1] {
			known = false
		}
		if !known && len(counts) >= maxCycleWindows {
			// the table is full and this window is new to it: counting it in a
			// fresh table keeps a repeat that begins past the bound detectable,
			// while the table stays bounded. A loop that repeats from the start
			// was decided before the table filled.
			counts = make(map[uint64]gramCount, maxCycleWindows)
		}
		if known {
			if period == 0 {
				distance := start - seen.last
				if s[start:i+1] == s[start-distance:i+1-distance] && !paddingWindow(s, start, i+1) {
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
				if !repeated && seen.count >= MaxSequenceCount && !paddingWindow(s, start, start+cycleGramLength) {
					repeated = true
				}
			}
		} else {
			seen = gramCount{count: 1, end: i}
		}
		if !block && period > 0 && run+period >= MaxSequenceCount*max(period, cycleGramLength) {
			if !runChecked {
				runChecked = true
				runExempt = oneQueryValue(s, query, i-(run+period)+1, i+1) ||
					repeatedParameter(s, query, i-(run+period)+1, i+1, period)
			}
			// the block is found, but the scan goes on: the windows after this
			// point are still counted, and the repeated-gram answer is the one
			// that count gives, not the block result
			block = !runExempt
		}
		seen.last = start
		counts[hash] = seen
	}
	return block, repeated
}

// oneQueryValue reports whether the run at s[start:end] lies inside one value of
// the query: a chart's data, a padded token. A value repeats a short unit all
// the time and the crawl was sent to the page on purpose, so it is not a loop.
func oneQueryValue(s string, query, start, end int) bool {
	if query < 0 || start <= query || start >= end {
		return false
	}
	if strings.ContainsAny(s[start:end], "&/?") {
		return false
	}
	// a separator written as an escape is still a separator: a directory loop
	// that encodes its slashes is a loop
	if strings.Contains(strings.ToLower(s[start:end]), "%2f") {
		return false
	}
	// the run is inside the value that follows the last "=" before it, with no
	// other pair in between
	eq := strings.LastIndexByte(s[query:start], '=')
	if eq < 0 {
		return false
	}
	return strings.IndexByte(s[query+eq:start], '&') < 0
}

// repeatedParameter reports whether the block that ends at end and starts at
// start is one name=value pair of the query, repeated: a cart or a filter
// writes the same parameter many times with the same value, and that url is one
// the crawl walked into on purpose, not a loop it is following.
func repeatedParameter(s string, query, start, end, period int) bool {
	if query < 0 || start <= query || start >= end {
		return false
	}
	// the run can begin in the middle of a pair, so it is widened to the
	// boundaries of the pairs it covers before it is read
	if amp := strings.LastIndexByte(s[:start], '&'); amp > query {
		start = amp + 1
	} else {
		start = query + 1
	}
	pairs := strings.Split(s[start:end], "&")
	if len(pairs) > 1 {
		// only the pairs that lie wholly inside the run are compared: the run
		// ends in the middle of the next pair, or at an empty one, and neither
		// is part of the list
		last := pairs[len(pairs)-1]
		if last == "" ||
			(end < len(s) && s[end] != '&') ||
			(len(last) < len(pairs[len(pairs)-2]) && strings.HasPrefix(pairs[len(pairs)-2], last)) {
			pairs = pairs[:len(pairs)-1]
		}
	}
	if len(pairs) < 3 {
		return false
	}
	// the first pair is the one before the list, so the list starts at the
	// second: one pair repeated is a list of the same line, while a run holding
	// two different pairs, or two values of one name, is a loop
	for _, pair := range pairs[2:] {
		if pair != pairs[1] {
			return false
		}
	}
	return strings.Contains(pairs[1], "=")
}

// paddingWindow reports whether the bytes in s[start:end] are one byte
// repeated, once the window is widened to the escapes it cuts through: a window
// that starts inside "%2F" begins with a hex digit, which would otherwise read
// as a second byte and hide the run.
func paddingWindow(s string, start, end int) bool {
	// the window is widened by at most one escape: a window that starts inside
	// "%2F" begins with a hex digit, which would read as a second byte and hide
	// the run. Walking back over a long run of raw "%" made the scan quadratic.
	if start > 0 && start < end && s[start-1] == '%' {
		start--
	} else if start >= 2 && start < end && s[start-2] == '%' {
		start -= 2
	}
	return singleByteRun(s[start:end])
}

// singleByteRun reports whether s is one byte repeated. A url that holds such a
// run - a padded parameter, a zero-filled buffer written as base64 - is not a
// cycle, though every window in it recurs at period one.
//
// Padding is written either as the byte itself or percent-encoded, and a run of
// "%00" is a run of one byte once it is decoded. The decoded bytes are compared,
// so the escape letters are not taken for variety; a window that ends inside an
// escape compares the bytes that are whole, which is what a sliding window over
// an encoded run looks like.
func singleByteRun(s string) bool {
	if s == "" {
		return true
	}
	var first byte
	seen := false
	for i := 0; i < len(s); {
		var b byte
		if s[i] == '%' {
			if i+2 >= len(s) {
				// the window ends inside an escape: the bytes before it stand
				break
			}
			high, okHigh := unhex(s[i+1])
			low, okLow := unhex(s[i+2])
			if !okHigh || !okLow {
				return false
			}
			b = high<<4 | low
			i += 3
		} else {
			b = s[i]
			i++
		}
		if !seen {
			first, seen = b, true
			continue
		}
		if b != first {
			return false
		}
	}
	return true
}

// unhex returns the value of one hexadecimal digit.
func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}
