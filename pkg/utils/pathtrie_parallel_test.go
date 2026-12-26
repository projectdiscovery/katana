package utils

import (
	"fmt"
	"math/rand"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// A crawl fingerprints the urls its workers discover at the same time, so two
// hosts must not have to wait for each other and one host must keep one trie.
func TestPathTrieConcurrentFingerprint(t *testing.T) {
	const hosts, children, workers = 8, 40, 8

	// a threshold no host reaches, so a segment's fingerprint is its own value
	// whatever order the workers add it in
	serial := NewPathTrie(1000)
	want := make(map[string][]string, hosts*children)
	for h := 0; h < hosts; h++ {
		host := fmt.Sprintf("host%d.example.com", h)
		for c := 0; c < children; c++ {
			path := []string{"api", fmt.Sprintf("item-%d", c)}
			want[fmt.Sprintf("%s/%d", host, c)] = serial.Fingerprint(host, path)
		}
	}

	parallel := NewPathTrie(1000)
	var mu sync.Mutex
	got := make(map[string][]string, hosts*children)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for h := 0; h < hosts; h++ {
				host := fmt.Sprintf("host%d.example.com", h)
				for c := 0; c < children; c++ {
					path := []string{"api", fmt.Sprintf("item-%d", c)}
					result := parallel.Fingerprint(host, path)
					mu.Lock()
					got[fmt.Sprintf("%s/%d", host, c)] = result
					mu.Unlock()
				}
			}
		}(w)
	}
	wg.Wait()

	for key, segments := range want {
		require.Equal(t, segments, got[key], "path %s", key)
	}
}

// Workers fingerprint the same host at once: the trie has to stay consistent
// while they do, and every answer has to be one the trie could give.
func TestPathTrieConcurrentSameHost(t *testing.T) {
	trie := NewPathTrie(4)
	host := "example.com"

	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for c := 0; c < 50; c++ {
				path := []string{"api", fmt.Sprintf("item-%d", (w*50+c)%80)}
				result := trie.Fingerprint(host, path)
				require.Len(t, result, 2)
				require.Equal(t, "api", result[0])
			}
		}(w)
	}
	wg.Wait()

	// past the promotion threshold every value at that position is a parameter
	require.Equal(t, []string{"api", "{param}"}, trie.Fingerprint(host, []string{"api", "item-new"}))
}

// The fast path that keeps a segment out of the expressions must not change
// which segments they match.
func TestNormalizeSegmentMatchesPatterns(t *testing.T) {
	reference := func(segment string) (string, bool) {
		for _, p := range segmentPatterns {
			if p.regex.MatchString(segment) {
				if p.validate != nil && !p.validate(segment) {
					continue
				}
				return p.placeholder, true
			}
		}
		return segment, false
	}

	random := rand.New(rand.NewSource(5))
	alphabets := []string{
		"0123456789abcdef",
		"0123456789abcdefABCDEF-",
		"0123456789-",
		"abcdefghijklmnopqrstuvwxyz",
		"0123456789abcdefgh-_.",
	}
	segments := []string{"", "users", "v1", "api", "-", "deadbeef", "0123456789abcdef0123456789abcdef"}
	for i := 0; i < 500; i++ {
		alphabet := alphabets[random.Intn(len(alphabets))]
		size := 1 + random.Intn(40)
		segment := make([]byte, size)
		for j := range segment {
			segment[j] = alphabet[random.Intn(len(alphabet))]
		}
		segments = append(segments, string(segment))
	}

	for _, segment := range segments {
		gotValue, gotMatched := normalizeSegment(segment)
		wantValue, wantMatched := reference(segment)
		require.Equal(t, wantMatched, gotMatched, "segment %q", segment)
		require.Equal(t, wantValue, gotValue, "segment %q", segment)
	}
}

// The fingerprint of a url is on the path of every discovery a crawl makes when
// -fs is set.
func BenchmarkFingerprintURL(b *testing.B) {
	trie := NewPathTrie(0)
	url := "https://example.com/api/v1/users/12345/orders?page=2&sort=asc"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		FingerprintURL(url, trie)
	}
}

// The trie is walked by every worker of a crawl at once; this is what the locks
// around it cost when the hosts are spread over the stripes.
func BenchmarkPathTrieFingerprintParallel(b *testing.B) {
	trie := NewPathTrie(0)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			host := fmt.Sprintf("host%d.example.com", i%64)
			trie.Fingerprint(host, []string{"api", fmt.Sprintf("item-%d", i)})
			i++
		}
	})
}

// The fingerprint keeps the parameter names and drops the values, so reading
// the names off the raw query must give the same names url.Values would.
func TestQueryKeys(t *testing.T) {
	cases := map[string][]string{
		"":            {},
		"a=1":         {"a"},
		"b=2&a=1":     {"a", "b"},
		"a=1&a=2":     {"a"},
		"a%20b=1":     {"a b"},
		"a+b=1":       {"a b"},
		"a":           {"a"},
		"a=1&b":       {"a", "b"},
		"a=1&&b=2":    {"a", "b"},
		"x=%zz&y=1":   {"y"},
		"a=1;b=2":     {},
		"a%2=1&b=2":   {"b"},
		"page=2&sort": {"page", "sort"},
	}
	for raw, want := range cases {
		require.Equal(t, want, queryKeys(raw), "query %q", raw)
	}
}
