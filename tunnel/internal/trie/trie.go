package trie

import (
	"encoding/binary"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	trieMagic   = 0x54524945 // "TRIE" in hex
	trieVersion = 2
	headerSize  = 16
)

// MmapTrie represents a read-only memory-mapped DomainTrie.
type MmapTrie struct {
	file   *os.File
	buffer []byte
	limit  int
}

// LoadMmapTrie opens a file and memory-maps its contents.
func LoadMmapTrie(path string) (*MmapTrie, error) {
	if path == "" {
		return nil, fmt.Errorf("empty path")
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open trie file: %w", err)
	}

	stat, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("failed to stat trie file: %w", err)
	}

	size := stat.Size()
	if size < headerSize {
		f.Close()
		return nil, fmt.Errorf("file too small to be a valid trie")
	}

	// Memory map the file (Read Only)
	data, err := unix.Mmap(int(f.Fd()), 0, int(size), unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("mmap failed: %w", err)
	}

	magic := binary.BigEndian.Uint32(data[0:4])
	if magic != trieMagic {
		unix.Munmap(data)
		f.Close()
		return nil, fmt.Errorf("invalid trie magic: expected %X, got %X", trieMagic, magic)
	}

	version := binary.BigEndian.Uint32(data[4:8])
	if version != trieVersion {
		unix.Munmap(data)
		f.Close()
		return nil, fmt.Errorf("invalid trie version: expected %d, got %d", trieVersion, version)
	}

	if err := validateLayout(data); err != nil {
		unix.Munmap(data)
		f.Close()
		return nil, fmt.Errorf("malformed trie: %w", err)
	}

	return &MmapTrie{
		file:   f,
		buffer: data,
		limit:  int(size),
	}, nil
}

// Close unmaps the memory and closes the file.
func (m *MmapTrie) Close() {
	if m.buffer != nil {
		unix.Munmap(m.buffer)
		m.buffer = nil
	}
	if m.file != nil {
		m.file.Close()
		m.file = nil
	}
}

// ContainsOrParent checks if a domain or any of its parent domains exists in the trie.
// It also checks for wildcard (*) matches from top to bottom.
func (m *MmapTrie) ContainsOrParent(domain string) bool {
	if m.buffer == nil {
		return false
	}
	// Split and sanitize labels
	labels := strings.Split(domain, ".")
	return m.matchWithWildcard(headerSize, labels, len(labels)-1)
}

// matchWithWildcard recursively checks exact and wildcard matches.
func (m *MmapTrie) matchWithWildcard(nodeOffset int, labels []string, index int) bool {
	if index < 0 {
		return false
	}
	if nodeOffset < 0 || nodeOffset >= m.limit {
		return false
	}

	targetLabel := labels[index]

	// 1. Try exact label match
	exactOffset := m.findChildOffset(nodeOffset, targetLabel)
	if exactOffset != -1 {
		if m.isTerminal(exactOffset) {
			return true
		}
		if m.matchWithWildcard(exactOffset, labels, index-1) {
			return true
		}
	}

	// 2. Try wildcard `*` match (a literal "*" label already took this path above)
	if targetLabel == "*" {
		return false
	}
	wildcardOffset := m.findChildOffset(nodeOffset, "*")
	if wildcardOffset != -1 {
		if m.isTerminal(wildcardOffset) {
			return true
		}
		if m.matchWithWildcard(wildcardOffset, labels, index-1) {
			return true
		}
	}

	return false
}

func (m *MmapTrie) isTerminal(nodeOffset int) bool {
	if nodeOffset < 0 || nodeOffset >= m.limit {
		return false
	}
	return m.buffer[nodeOffset] != 0
}

func (m *MmapTrie) findChildOffset(nodeOffset int, targetLabel string) int {
	if nodeOffset < 0 || nodeOffset+5 > m.limit {
		return -1
	}

	targetBytes := []byte(targetLabel)
	targetLen := len(targetBytes)

	pos := nodeOffset + 1 // skip isTerminal byte

	// BigEndian: read uint32 (4 bytes) for child count
	childCount := int(binary.BigEndian.Uint32(m.buffer[pos : pos+4]))
	pos += 4

	for c := 0; c < childCount; c++ {
		if pos+2 > m.limit {
			return -1 // buffer too short
		}
		labelLen := int(binary.BigEndian.Uint16(m.buffer[pos : pos+2]))
		pos += 2

		if pos+labelLen+4 > m.limit {
			return -1 // corrupted data
		}

		if labelLen == targetLen {
			match := true
			for b := 0; b < labelLen; b++ {
				if m.buffer[pos+b] != targetBytes[b] {
					match = false
					break
				}
			}
			if match {
				childOffset := int(binary.BigEndian.Uint32(m.buffer[pos+labelLen : pos+labelLen+4]))
				if childOffset < headerSize || childOffset >= m.limit {
					// Invalid offset
					return -1
				}
				return childOffset
			}
		}

		pos += labelLen + 4 // skip label bytes + child offset
	}

	return -1 // label not found
}

// validateLayout checks the breadth-first layout the compiler writes: node
// records tile the file after the header, and the k-th child offset in file
// order points at record k+1. Every node then has exactly one parent that
// precedes it, so the file is a tree and a lookup visits each node at most once.
func validateLayout(buf []byte) error {
	next := childCursor{pos: headerSize}
	for off, n := headerSize, 0; off < len(buf); n++ {
		if n > 0 {
			child, ok := next.child(buf, off)
			if !ok || child != off {
				return fmt.Errorf("node at %d is not the next child offset", off)
			}
		}
		end, ok := recordEnd(buf, off)
		if !ok {
			return fmt.Errorf("node at %d runs past end of file", off)
		}
		off = end
	}
	if child, ok := next.child(buf, len(buf)); ok {
		return fmt.Errorf("child offset %d points past the last node", child)
	}
	return nil
}

// recordEnd returns the offset just past the node record at off.
func recordEnd(buf []byte, off int) (int, bool) {
	if off+5 > len(buf) {
		return 0, false
	}
	count := binary.BigEndian.Uint32(buf[off+1 : off+5])
	pos := off + 5
	for ; count > 0; count-- {
		if pos+2 > len(buf) {
			return 0, false
		}
		pos += 2 + int(binary.BigEndian.Uint16(buf[pos:pos+2])) + 4
		if pos > len(buf) {
			return 0, false
		}
	}
	return pos, true
}

// childCursor walks child offsets in file order, trailing the record scan.
type childCursor struct {
	pos  int    // next unread byte
	left uint32 // children left in the current record
}

// child returns the next child offset, reading only records that end before limit.
func (c *childCursor) child(buf []byte, limit int) (int, bool) {
	for c.left == 0 {
		if c.pos >= limit {
			return 0, false
		}
		c.left = binary.BigEndian.Uint32(buf[c.pos+1 : c.pos+5])
		c.pos += 5
	}
	c.left--
	labelLen := int(binary.BigEndian.Uint16(buf[c.pos : c.pos+2]))
	c.pos += 2 + labelLen + 4
	return int(binary.BigEndian.Uint32(buf[c.pos-4 : c.pos])), true
}
