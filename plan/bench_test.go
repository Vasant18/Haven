package plan

import (
	"fmt"
	"testing"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/analyze"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/entry"
)

// A plan over 10,000 files and 30 snapshots after the clean point, a fifth of the
// files changed in each, half of the changes the attack's.
func BenchmarkAPlanOf10000Files(b *testing.B) {
	files := map[string]manifest.Entry{}
	for i := range 10000 {
		p := fmt.Sprintf("d%03d/f%05d", i%100, i)
		files[p] = manifest.Entry{Path: p, Kind: manifest.File, Mode: 0o644, Size: 4000, Chunks: []chunk.Hash{h(p)}}
	}
	entries := func() []manifest.Entry {
		var out []manifest.Entry
		for _, e := range files {
			out = append(out, e)
		}
		return out
	}
	snaps := []Snapshot{snap(0, entry.Clean, entries()...), snap(1, entry.Clean, entries()...), snap(2, entry.Clean, entries()...)}
	for s := 3; s < 33; s++ {
		var ms []analyze.Measured
		for i := s; i < 10000; i += 5 {
			p := fmt.Sprintf("d%03d/f%05d", i%100, i)
			e := files[p]
			c := h(fmt.Sprint(p, s))
			e.Chunks = []chunk.Hash{c}
			files[p] = e
			ms = append(ms, analyze.Measured{Path: p, Kind: "modified", Chunk: c, Random: i%2 == 0})
		}
		sn := snap(s, entry.Infected, entries()...)
		measured(&sn, ms...)
		snaps = append(snaps, sn)
	}
	inc, err := Find(snaps, Options{Margin: asset.Margin{Snapshots: 2}})
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if _, err := Hybrid(snaps, inc, nil); err != nil {
			b.Fatal(err)
		}
	}
}
