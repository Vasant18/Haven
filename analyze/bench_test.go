package analyze

import (
	"fmt"
	"testing"

	"github.com/Vasant18/haven/entry"
)

// A snapshot of 2,000 files against the one before, 200 of them changed and half
// of those encrypted: what one analysis costs, its samples read cold.
func BenchmarkASnapshotJudged(b *testing.B) {
	files := map[string][]byte{}
	for i := range 2000 {
		files[fmt.Sprintf("d%02d/f%04d.txt", i%40, i)] = text(uint64(i), 6000)
	}
	w := newWorld(b, files)
	w.snap()
	prev, history := w.prev, append([]entry.Verdict{}, w.history...)
	changed := map[string][]byte{}
	for i := range 200 {
		p := fmt.Sprintf("d%02d/f%04d.txt", i%40, i)
		if i%2 == 0 {
			changed[p] = random(uint64(i), 6000)
		} else {
			changed[p] = append(append([]byte{}, files[p]...), text(uint64(9000+i), 500)...)
		}
	}
	for p, c := range changed {
		w.files[p] = c
	}
	b.ResetTimer()
	for b.Loop() {
		w.prev, w.history, w.cache = prev, history, NewCache(0)
		if v, _ := w.snap(); v.Verdict == entry.Clean {
			b.Fatalf("%+v", v)
		}
	}
}
