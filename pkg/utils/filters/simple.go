package filters

import (
	"crypto/md5"
	"encoding/hex"
	"sync"

	"github.com/projectdiscovery/hmap/store/hybrid"
	stringsutil "github.com/projectdiscovery/utils/strings"
)

const (
	// TODO: this should be lowered to a reasonable amount (eg: 1024-2048-4096)
	MaxChromeURLLength = 2097152
	// TODO: fine tune the number
	MinSequenceLength = 10
	MaxSequenceCount  = 10
)

// maxSequenceScanLength bounds the url handed to the longest repeating
// sequence scan, which is quadratic in the url: about ten milliseconds here.
const maxSequenceScanLength = 4096

// Simple is a simple unique URL filter.
//
// The URLs are maintained in a global sync.Map for
// deduplication and no normalization is performed.
type Simple struct {
	// mu makes the lookup and the insert of a key one step: crawl workers
	// report what they find concurrently, and two of them that both missed the
	// key would both be told it is unique.
	mu   sync.Mutex
	data *hybrid.HybridMap
}

// NewSimple returns a new simple filter
func NewSimple() (*Simple, error) {
	hmap, err := hybrid.New(hybrid.DefaultDiskOptions)
	if err != nil {
		return nil, err
	}
	return &Simple{data: hmap}, nil
}

// UniqueURL returns true if the URL is unique
func (s *Simple) UniqueURL(url string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, found := s.data.Get(url)
	if found {
		return false
	}
	_ = s.data.Set(url, nil)
	return true
}

// HasURL returns true if the URL was already seen, without marking it
func (s *Simple) HasURL(url string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, found := s.data.Get(url)
	return found
}

// UniqueContent returns true if the content is unique
func (s *Simple) UniqueContent(data []byte) bool {
	hash := md5.Sum([]byte(data))
	encoded := hex.EncodeToString(hash[:])

	s.mu.Lock()
	defer s.mu.Unlock()

	_, found := s.data.Get(encoded)
	if found {
		return false
	}
	_ = s.data.Set(encoded, nil)
	return true
}

// Close closes the filter and releases associated resources
func (s *Simple) Close() {
	_ = s.data.Close()
}

// IsCycle attempts to determine if the url is a cycle loop
func (s *Simple) IsCycle(url string) bool {
	if len(url) > MaxChromeURLLength {
		return true
	}

	block, repeated := scanGrams(url)
	if block {
		return true
	}
	// any other url is a cycle by the longest repeating sequence: a sequence
	// longer than MinSequenceLength found MaxSequenceCount times. Such a url
	// holds that many disjoint copies of one window, so the window count rules
	// out most urls without the scan, which is quadratic and so runs only up to
	// the length the crawler bounded it to before.
	if !repeated || len(url) > maxSequenceScanLength {
		return false
	}
	sequence := stringsutil.LongestRepeatingSequence(url)
	return sequence.Count >= MaxSequenceCount && len(sequence.Sequence) > MinSequenceLength
}
