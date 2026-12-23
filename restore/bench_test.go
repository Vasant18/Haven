package restore

import (
	"fmt"
	"strings"
	"testing"
)

// A clean room of 64 MiB in 256 files, written and read back.
func BenchmarkACleanRoom(b *testing.B) {
	s := store{}
	fs := map[string]string{}
	for i := range 256 {
		fs[fmt.Sprintf("d%02d/f%03d", i%16, i)] = strings.Repeat(fmt.Sprintf("line %d of file %d\n", i, i), (256<<10)/10)[:256<<10]
	}
	dirs := map[string]uint32{}
	for i := range 16 {
		dirs[fmt.Sprintf("d%02d", i)] = 0o755
	}
	id := tree(b, s, fs, dirs)
	b.SetBytes(64 << 20)
	for b.Loop() {
		room := b.TempDir() + "/room"
		if _, err := CleanRoom(ctx, s, id, room); err != nil {
			b.Fatal(err)
		}
	}
}
