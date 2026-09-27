package tunnel

import (
	"path/filepath"
	"strings"
	"sync/atomic"
)

// filterSet is one immutable generation of mmap'd tries and bloom filters.
// Readers pin it with acquireFilters/release; its mappings are unmapped only
// once the engine has retired it and the last reader has let go, so a swap or
// Stop never pulls a mapping out from under a lookup.
type filterSet struct {
	adTries    []*MmapTrie
	adTrieIDs  []string
	secTries   []*MmapTrie
	secTrieIDs []string

	// Bloom filters for fast pre-filtering (skip trie if definitely clean)
	adBlooms  []*BloomFilter
	secBlooms []*BloomFilter

	refs atomic.Int64 // the engine's reference plus one per reader
}

// loadFilterSet maps the comma-separated trie and bloom paths. Files that
// fail to load are logged and skipped.
func loadFilterSet(adTriePathsCsv, secTriePathsCsv, adBloomPathsCsv, secBloomPathsCsv string) *filterSet {
	fs := &filterSet{}
	fs.refs.Store(1)
	fs.adTries, fs.adTrieIDs = loadTries(adTriePathsCsv, "Ad")
	fs.secTries, fs.secTrieIDs = loadTries(secTriePathsCsv, "Security")
	fs.adBlooms = loadBlooms(adBloomPathsCsv, "Ad")
	fs.secBlooms = loadBlooms(secBloomPathsCsv, "Security")
	return fs
}

func loadTries(pathsCsv, kind string) (tries []*MmapTrie, ids []string) {
	for _, path := range strings.Split(pathsCsv, ",") {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		t, err := LoadMmapTrie(path)
		if err != nil {
			logf("Failed to load %s Trie from %s: %v", kind, path, err)
			continue
		}
		tries = append(tries, t)
		ids = append(ids, strings.TrimSuffix(filepath.Base(path), ".trie"))
		logf("Loaded %s Trie from Go native Mmap: %s", kind, path)
	}
	return tries, ids
}

func loadBlooms(pathsCsv, kind string) (blooms []*BloomFilter) {
	for _, path := range strings.Split(pathsCsv, ",") {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		bf, err := LoadBloomFilter(path)
		if err != nil {
			logf("Failed to load %s Bloom Filter from %s: %v", kind, path, err)
			continue
		}
		blooms = append(blooms, bf)
		logf("Loaded %s Bloom Filter for fast pre-filtering: %s", kind, path)
	}
	return blooms
}

// acquireFilters pins the current filter set, or returns nil if none is
// loaded. Callers must release it.
func (e *Engine) acquireFilters() *filterSet {
	for {
		fs := e.filters.Load()
		if fs == nil {
			return nil
		}
		n := fs.refs.Load()
		// n == 0: retired and closed between Load and here; the engine
		// has already published its successor.
		if n > 0 && fs.refs.CompareAndSwap(n, n+1) {
			return fs
		}
	}
}

// swapFilters publishes fs (nil to clear) and retires the previous set.
func (e *Engine) swapFilters(fs *filterSet) {
	e.filters.Swap(fs).release()
}

func (fs *filterSet) release() {
	if fs != nil && fs.refs.Add(-1) == 0 {
		fs.close()
	}
}

func (fs *filterSet) close() {
	for _, t := range fs.adTries {
		t.Close()
	}
	for _, t := range fs.secTries {
		t.Close()
	}
	for _, bf := range fs.adBlooms {
		bf.Close()
	}
	for _, bf := range fs.secBlooms {
		bf.Close()
	}
}

// match returns the IDs of the lists that block domain, security lists
// first. With firstOnly it stops at the first hit.
func (fs *filterSet) match(domain string, firstOnly bool) []string {
	if fs == nil {
		return nil
	}
	var ids []string
	check := func(tries []*MmapTrie, blooms []*BloomFilter, trieIDs []string, fallbackID string) bool {
		for i, t := range tries {
			if i < len(blooms) && !blooms[i].MightContainDomainOrParent(domain) {
				continue
			}
			if !t.ContainsOrParent(domain) {
				continue
			}
			id := fallbackID
			if i < len(trieIDs) {
				id = trieIDs[i]
			}
			ids = append(ids, id)
			if firstOnly {
				return true
			}
		}
		return false
	}
	if check(fs.secTries, fs.secBlooms, fs.secTrieIDs, "security") {
		return ids
	}
	check(fs.adTries, fs.adBlooms, fs.adTrieIDs, "filter_list")
	return ids
}
