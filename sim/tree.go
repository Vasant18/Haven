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
}

// NewTree is an empty tree whose chunks go to store.
func NewTree(store *Store) *Tree {
	return &Tree{files: map[string][]byte{}, dirty: map[string]bool{}, cut: map[string]manifest.Entry{}, store: store}
}

// Set gives a file new contents.
func (t *Tree) Set(p string, b []byte) {
	t.files[p] = b
	t.dirty[p] = true
}

// Delete removes a file.
func (t *Tree) Delete(p string) {
	delete(t.files, p)
	delete(t.cut, p)
	delete(t.dirty, p)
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
		}
		entries = append(entries, e)
	}
	t.dirty = map[string]bool{}
	raw, err := manifest.Encode(manifest.Manifest{Entries: cluster.WithDirs(entries)})
	if err != nil {
		return manifest.Manifest{}, chunk.Hash{}, err
	}
	m, err := manifest.Decode(raw)
	return m, chunk.Sum(raw), err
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
