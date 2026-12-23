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

// history makes snapshots from bytes: each byte a change to one of a few files,
// with what it was measured as. The verdicts are random too.
func fuzzHistory(b []byte) []Snapshot {
	contents := func(n byte) chunk.Hash { return h(fmt.Sprint("contents ", n%13)) }
	files := map[string]manifest.Entry{}
	for i := range 4 {
		p := fmt.Sprint("f", i)
		files[p] = manifest.Entry{Path: p, Kind: manifest.File, Mode: 0o644, Size: 100, Chunks: []chunk.Hash{contents(byte(i)), contents(byte(i + 5))}}
	}
	var snaps []Snapshot
	verdicts := []string{entry.Clean, entry.Clean, entry.Clean, entry.Suspect, entry.Infected}
	for i := 0; len(b) > 0 && i < 24; i++ {
		var ms []analyze.Measured
		for k := 0; k < 3 && len(b) >= 3; k++ {
			x, y, z := b[0], b[1], b[2]
			b = b[3:]
			p := fmt.Sprint("f", x%6)
			e, ok := files[p]
			switch {
			case y%7 == 0:
				delete(files, p)
				continue
			case !ok:
				e = manifest.Entry{Path: p, Kind: manifest.File, Mode: 0o644}
			}
			e.Chunks = append([]chunk.Hash{}, e.Chunks...)
			switch {
			case len(e.Chunks) == 0 || y%3 == 0:
				e.Chunks = append([]chunk.Hash{contents(y)}, e.Chunks...)
			default:
				e.Chunks[int(y)%len(e.Chunks)] = contents(y)
			}
			e.Size = int64(50 + int(z)*3)
			files[p] = e
			if z%5 != 0 {
				m := analyze.Measured{Path: p, Kind: "modified", Chunk: e.Chunks[int(z)%len(e.Chunks)], Random: z%4 == 0, Zero: z%9 == 0, Partial: z%11 == 0}
				ms = append(ms, m)
			}
		}
		var entries []manifest.Entry
		for _, e := range files {
			entries = append(entries, e)
		}
		s := snap(i, verdicts[int(b0(b))%len(verdicts)], entries...)
		if i < 3 {
			s.Verdict.Verdict = entry.Clean
		}
		measured(&s, ms...)
		for _, m := range ms {
			if m.Chunk == contents(7) {
				s.Evidence.Notes = append(s.Evidence.Notes, analyze.NoteSeen{Chunk: m.Chunk})
			}
		}
		snaps = append(snaps, s)
	}
	return snaps
}

func b0(b []byte) byte {
	if len(b) == 0 {
		return 0
	}
	return b[0]
}

// Whatever happened, every chunk the plan restores is the clean point's or one
// the analyzer measured as not random, nothing flagged, in a version that was not
// zeros or a note.
func FuzzHybrid(f *testing.F) {
	f.Add([]byte("an attack, and honest work beside it, snapshot by snapshot"))
	f.Add([]byte{1, 3, 1, 2, 6, 4, 3, 9, 8, 0, 0, 0, 5, 5, 5, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})
	f.Fuzz(func(t *testing.T, b []byte) {
		snaps := fuzzHistory(b)
		inc, err := Find(snaps, Options{Margin: asset.Margin{Snapshots: 1}})
		if err != nil || inc.CleanPoint < 0 {
			return
		}
		p, err := Hybrid(snaps, inc, nil)
		if err != nil {
			t.Fatal(err)
		}
		vouched := map[chunk.Hash]bool{}
		for _, e := range snaps[inc.CleanPoint].Manifest.Entries {
			for _, c := range e.Chunks {
				vouched[c] = true
			}
		}
		for i := inc.CleanPoint + 1; i < len(snaps); i++ {
			notes := map[chunk.Hash]bool{}
			for _, n := range snaps[i].Evidence.Notes {
				notes[n.Chunk] = true
			}
			for _, m := range snaps[i].Evidence.Files {
				if !m.Random && !m.Zero && flagged(m) == "" && !notes[m.Chunk] {
					vouched[m.Chunk] = true
				}
			}
		}
		for _, tree := range []manifest.Manifest{p.Tree} {
			for _, e := range tree.Entries {
				for _, c := range e.Chunks {
					if !vouched[c] {
						t.Fatalf("%s holds %s, which no one vouched for: %+v\n%+v", e.Path, c.String()[:6], e, p.Items)
					}
				}
			}
		}
	})
}
