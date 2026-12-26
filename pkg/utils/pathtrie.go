package utils

import (
	"sync"

	lru "github.com/hashicorp/golang-lru/v2"
)

// DefaultPromotionThreshold is the number of distinct children a trie node
// must accumulate before being promoted to a parameter node.
const DefaultPromotionThreshold = 10

// DefaultMaxHosts is the maximum number of hosts tracked by the LRU cache.
// When exceeded, the least recently used host's trie is evicted.
const DefaultMaxHosts = 10000

// PathTrie is a per-host adaptive trie that tracks unique path segments
// at each position. When a node accumulates more distinct children than
// the promotion threshold, it is promoted to a parameter node and all
// future values at that position are collapsed.
//
// Host tracking is bounded by an LRU cache to prevent unbounded memory
// growth during large crawls.
type PathTrie struct {
	// locks are taken by the host a call fingerprints. A crawl walks one trie
	// per host and every worker fingerprints the urls it discovers, so a single
	// lock would put all of them in one queue; with a stripe per host the tries
	// of two hosts are walked at the same time, and one host's trie is still
	// walked by one caller at a time. The stripes are fixed in number, so the
	// locks cost nothing per host.
	locks     [lockStripes]sync.Mutex
	// roots is the per-host trie cache, which is safe for concurrent use
	roots     *lru.Cache[string, *trieNode]
	threshold int
}

// lockStripes is the number of mutexes the trie keeps. A lock per host would be
// a map that grows with every host a crawl meets, so a fixed set of stripes
// keeps the memory bounded and still spreads the hosts of a crawl over them.
const lockStripes = 64

// lockFor returns the stripe of host, by an FNV-1a hash of the name.
func (t *PathTrie) lockFor(host string) *sync.Mutex {
	var hash uint32 = 2166136261
	for i := 0; i < len(host); i++ {
		hash ^= uint32(host[i])
		hash *= 16777619
	}
	return &t.locks[hash%lockStripes]
}

type trieNode struct {
	children   map[string]*trieNode
	paramChild *trieNode
	promoted   bool
}

// NewPathTrie creates a new PathTrie with the given promotion threshold.
// If threshold is <= 0, DefaultPromotionThreshold is used.
func NewPathTrie(threshold int) *PathTrie {
	if threshold <= 0 {
		threshold = DefaultPromotionThreshold
	}
	cache, _ := lru.New[string, *trieNode](DefaultMaxHosts)
	return &PathTrie{
		roots:     cache,
		threshold: threshold,
	}
}

// Fingerprint walks the trie for the given host and segments, returning
// a new slice where promoted positions are replaced with "{param}".
// Non-promoted segments are registered in the trie for future cardinality tracking.
func (t *PathTrie) Fingerprint(host string, segments []string) []string {
	lock := t.lockFor(host)
	lock.Lock()
	defer lock.Unlock()

	root, ok := t.roots.Get(host)
	if !ok {
		root = &trieNode{children: make(map[string]*trieNode)}
		t.roots.Add(host, root)
	}

	result := make([]string, len(segments))
	current := root

	for i, seg := range segments {
		if current.promoted {
			result[i] = "{param}"
			if current.paramChild == nil {
				current.paramChild = &trieNode{children: make(map[string]*trieNode)}
			}
			current = current.paramChild
			continue
		}

		child, exists := current.children[seg]
		if !exists {
			child = &trieNode{children: make(map[string]*trieNode)}
			current.children[seg] = child

			if len(current.children) > t.threshold {
				current.promoted = true
				current.paramChild = &trieNode{children: make(map[string]*trieNode)}
				current.children = nil
				result[i] = "{param}"
				current = current.paramChild
				continue
			}
		}

		result[i] = seg
		current = child
	}

	return result
}
