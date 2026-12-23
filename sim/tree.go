// Package sim makes the workloads Haven is evaluated on: directories that change
// as people and programs change them, attacks on them, and noise that looks like
// an attack and is not. It runs them snapshot by snapshot through the analyzer, as
// the control plane would, and says what was seen and when.
package sim

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/cluster"
)

// Tree is a directory in memory: file paths and their contents. Files are given
// new contents with Set, never changed in place, so that only what changed is cut
// into chunks again.
type Tree struct {
	files map[string][]byte
	dirty map[string]bool
	cut   map[string]manifest.Entry
	store *Store

	// Attacking says the attack is the one changing the tree, not honest work.
	Attacking bool
	// What the attack wrote, and what honest work did, as the truth to hold a
	// recovery to.
	taint   map[string][]byte   // a file the attack wrote: the start of what it wrote
	byHand  map[string]bool     // set or deleted by honest work since the last manifest
	gone    map[string]bool     // deleted by honest work since the last manifest
	Attack  map[chunk.Hash]bool // chunks the attack wrote that no honest contents have
	honest  map[chunk.Hash]bool
	Honest  map[string]Version // each file's latest honest version
	snapped int
}

// Version is a file's contents as of a snapshot, or its deletion.
type Version struct {
	At     int
	Chunks string // the chunks' hashes, joined
	Gone   bool
}

// NewTree is an empty tree whose chunks go to store.
func NewTree(store *Store) *Tree {
	return &Tree{files: map[string][]byte{}, dirty: map[string]bool{}, cut: map[string]manifest.Entry{}, store: store,
		taint: map[string][]byte{}, byHand: map[string]bool{}, gone: map[string]bool{}, Attack: map[chunk.Hash]bool{}, honest: map[chunk.Hash]bool{}, Honest: map[string]Version{}}
}

// Set gives a file new contents.
func (t *Tree) Set(p string, b []byte) {
	t.files[p] = b
	t.dirty[p] = true
	switch {
	case t.Attacking && len(b) == 0:
		// Nothing written: no prefix of it to follow.
		delete(t.taint, p)
		delete(t.byHand, p)
	case t.Attacking:
		t.taint[p] = bytes.Clone(b[:min(len(b), 64)])
		delete(t.byHand, p)
	case t.taint[p] != nil && bytes.HasPrefix(b, t.taint[p]):
		// Honest work on what the attack wrote: still the attack's.
	default:
		delete(t.taint, p)
		t.byHand[p] = true
	}
	delete(t.gone, p)
}

// Delete removes a file.
func (t *Tree) Delete(p string) {
	delete(t.files, p)
	delete(t.cut, p)
	delete(t.dirty, p)
	delete(t.taint, p)
	if !t.Attacking {
		t.byHand[p], t.gone[p] = true, true
	} else {
		delete(t.byHand, p)
	}
}

// Get is a file's contents.
func (t *Tree) Get(p string) ([]byte, bool) {
	b, ok := t.files[p]
	return b, ok
}

// Paths is every file's path, sorted, or those under prefix.
func (t *Tree) Paths(prefix string) []string {
	var out []string
	for _, p := range slices.Sorted(maps.Keys(t.files)) {
		if strings.HasPrefix(p, prefix) {
			out = append(out, p)
		}
	}
	return out
}

// Len is how many files there are.
func (t *Tree) Len() int { return len(t.files) }

// Manifest cuts what changed into chunks, keeps them in the store, and returns the
// manifest and id of the tree but for what excluded leaves out.
func (t *Tree) Manifest(excluded func(string) bool) (manifest.Manifest, chunk.Hash, error) {
	var entries []manifest.Entry
	for _, p := range slices.Sorted(maps.Keys(t.files)) {
		if excluded != nil && excluded(p) {
			continue
		}
		e, ok := t.cut[p]
		if !ok || t.dirty[p] {
			b := t.files[p]
			e = manifest.Entry{Path: p, Kind: manifest.File, Mode: 0o644, Size: int64(len(b))}
			chunk.Split(bytes.NewReader(b), func(c []byte) error {
				h := chunk.Sum(c)
				t.store.put(h, c)
				e.Chunks = append(e.Chunks, h)
				return nil
			})
			t.cut[p] = e
			for _, h := range e.Chunks {
				// First seen decides: the attack's chunks moved or copied by honest
				// work are still the attack's.
				switch {
				case t.taint[p] != nil && !t.honest[h]:
					t.Attack[h] = true
				case t.taint[p] == nil && !t.Attack[h]:
					t.honest[h] = true
				}
			}
		}
		entries = append(entries, e)
	}
	for p := range t.byHand {
		if excluded != nil && excluded(p) {
			continue
		}
		if t.gone[p] {
			t.Honest[p] = Version{At: t.snapped, Gone: true}
		} else if e, ok := t.cut[p]; ok && t.taint[p] == nil && !slices.ContainsFunc(e.Chunks, func(h chunk.Hash) bool { return t.Attack[h] }) {
			t.Honest[p] = Version{At: t.snapped, Chunks: Key(e.Chunks)}
		}
	}
	t.byHand, t.gone = map[string]bool{}, map[string]bool{}
	t.snapped++
	t.dirty = map[string]bool{}
	raw, err := manifest.Encode(manifest.Manifest{Entries: cluster.WithDirs(entries)})
	if err != nil {
		return manifest.Manifest{}, chunk.Hash{}, err
	}
	m, err := manifest.Decode(raw)
	return m, chunk.Sum(raw), err
}

// Key joins chunks' hashes, to compare contents.
func Key(hs []chunk.Hash) string {
	var b strings.Builder
	for _, h := range hs {
		b.Write(h[:])
	}
	return b.String()
}

// Store is chunks in memory, standing in for ARK.
type Store struct {
	m map[chunk.Hash][]byte
}

func NewStore() *Store { return &Store{m: map[chunk.Hash][]byte{}} }

func (s *Store) put(h chunk.Hash, c []byte) {
	if _, ok := s.m[h]; !ok {
		s.m[h] = bytes.Clone(c)
	}
}

func (s *Store) Get(ctx context.Context, h chunk.Hash) ([]byte, error) {
	b, ok := s.m[h]
	if !ok {
		return nil, fmt.Errorf("no chunk %s", h)
	}
	return b, nil
}

// Content makers, the same for the same seed.

var words = strings.Fields(`the budget was approved by the board after the audit and the figures for the
	quarter were revised so that the margin holds and the plan for next year stays on track with the team
	customer invoice payment schedule contract renewal meeting minutes action owner deadline report draft
	review signed final regional office supplier pricing forecast actual variance summary note follow up`)

// Text is n bytes of prose.
func Text(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 1))
	var b strings.Builder
	b.Grow(n + 16)
	for b.Len() < n {
		b.WriteString(words[r.IntN(len(words))])
		if r.IntN(12) == 0 {
			b.WriteString(".\n")
		} else {
			b.WriteByte(' ')
		}
	}
	return []byte(b.String()[:n])
}

// Source is n bytes of something like code.
func Source(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 2))
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "func handle%d(ctx context.Context, req *Request) (*Response, error) {\n\tif req.N > %d {\n\t\treturn nil, errTooBig\n\t}\n\treturn &Response{Value: req.N * %d}, nil\n}\n\n", i, r.IntN(1000), r.IntN(97))
	}
	return []byte(b.String()[:n])
}

// Photo is n bytes of a JPEG: its header, and what follows looks random.
func Photo(seed uint64, n int) []byte {
	return withHeader([]byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01, 0x01, 0x00}, Random(seed, n))
}

// Zip is n bytes of a zip archive of something already compressed.
func Zip(seed uint64, n int) []byte {
	return withHeader([]byte("PK\x00\x00\x00\x00\x00"), Random(seed, n))
}

// Pack is n bytes of a git pack.
func Pack(seed uint64, n int) []byte {
	return withHeader([]byte("PACK\x00\x00\x00"), Random(seed, n))
}

func withHeader(h, b []byte) []byte {
	copy(b, h)
	return b
}

// Random is n bytes of noise: ciphertext, or compressed data.
func Random(seed uint64, n int) []byte {
	var s [32]byte
	for i := range 8 {
		s[i] = byte(seed >> (8 * i))
	}
	b := make([]byte, n)
	rand.NewChaCha8(s).Read(b)
	return b
}
