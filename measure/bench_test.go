package measure

import (
	"bytes"
	"compress/gzip"
	"math/rand/v2"
	"testing"
)

func sample(random bool) []byte {
	b := make([]byte, Sample)
	if random {
		rand.NewChaCha8([32]byte{1}).Read(b)
		return b
	}
	for i := range b {
		b[i] = "the quick brown fox jumps over the lazy dog "[i%44]
	}
	return b
}

func BenchmarkRandom(b *testing.B) {
	s := sample(true)
	b.SetBytes(int64(len(s)))
	for b.Loop() {
		Random(s)
	}
}

// A gzip sample that inflates to 512 KiB, every kilobyte of which Compressed
// judges: the most work it does for a sample.
func BenchmarkCompressed(b *testing.B) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(bytes.Repeat(sample(false), 8))
	zw.Close()
	s := buf.Bytes()[:min(buf.Len(), Sample)]
	b.SetBytes(8 * Sample)
	for b.Loop() {
		Compressed(s)
	}
}
