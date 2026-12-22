package measure

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/rand"
	"strings"
	"testing"
)

func TestCompressedTellsCompressionFromCiphertext(t *testing.T) {
	text := []byte(strings.Repeat("2026-12-23T10:00:00Z INFO request served in 12 ms for customer 4711 from the north office\n", 2000))
	key := make([]byte, 200<<10)
	rand.Read(key)
	gz := func(b []byte, level int) []byte {
		var w bytes.Buffer
		z, _ := gzip.NewWriterLevel(&w, level)
		z.Write(b)
		z.Close()
		return w.Bytes()
	}
	var zl bytes.Buffer
	zw := zlib.NewWriter(&zl)
	zw.Write(text)
	zw.Close()

	compressed := map[string][]byte{
		"gzip of text":            gz(text, gzip.DefaultCompression),
		"gzip of text, the start": gz(text, gzip.BestCompression)[:600],
		"zlib of text":            zl.Bytes(),
	}
	for name, b := range compressed {
		if !Compressed(b) {
			t.Errorf("%s: not called compressed", name)
		}
		if name != "gzip of text, the start" && !Random(b[:min(len(b), Sample)]) {
			t.Logf("%s does not look random either (entropy %.2f)", name, Entropy(b))
		}
	}
	fakeHeader := append([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}, key[:4000]...)
	notCompressed := map[string][]byte{
		"ciphertext":                       key,
		"ciphertext with a gzip header":    fakeHeader,
		"ciphertext in stored gzip blocks": gz(key, gzip.NoCompression),
		"gzip of ciphertext":               gz(key, gzip.BestCompression),
		"ciphertext with a zip header":     append([]byte("PK\x03\x04\x14\x00\x00\x00\x08\x00"), key[:4000]...),
		"text":                             text,
		"empty":                            nil,
		"a bzip2 header, then ciphertext":  append([]byte("BZh9"), key[:4000]...),
	}
	for name, b := range notCompressed {
		if Compressed(b) {
			t.Errorf("%s: called compressed", name)
		}
	}
	// A small stream of zeros, then ciphertext: the stream does not take it all.
	var zeros bytes.Buffer
	zw2 := zlib.NewWriter(&zeros)
	zw2.Write(make([]byte, Sample))
	zw2.Close()
	if Compressed(append(gz(make([]byte, Sample), gzip.BestCompression), key[:60000]...)) {
		t.Error("gzip of zeros followed by ciphertext: called compressed")
	}
	if Compressed(append(zeros.Bytes(), key[:4000]...)) {
		t.Error("zlib of zeros followed by ciphertext: called compressed")
	}
	// One stream: megabytes of zeros, which take a few kilobytes, then ciphertext.
	var long bytes.Buffer
	lz, _ := gzip.NewWriterLevel(&long, gzip.BestCompression)
	lz.Write(make([]byte, 5<<20))
	lz.Write(key[:50000])
	lz.Close()
	if Compressed(long.Bytes()[:min(long.Len(), Sample)]) {
		t.Error("a stream of zeros, then ciphertext: called compressed")
	}
	// One stream that takes the whole sample: a few megabytes of zeros, which take
	// a few kilobytes, and a block of ciphertext stored beside them. The whole
	// output is mostly zeros; a window of it is not.
	var thin bytes.Buffer
	tz, _ := gzip.NewWriterLevel(&thin, gzip.BestCompression)
	tz.Write(make([]byte, 3<<20))
	tz.Flush()
	tz.Write(key[:40000])
	tz.Close()
	if thin.Len() > Sample {
		t.Fatalf("the thinned stream is %d bytes, more than a sample", thin.Len())
	}
	if Compressed(thin.Bytes()) {
		t.Error("ciphertext thinned out by zeros in one stream: called compressed")
	}
	// Two gzip members, the second ciphertext stored.
	two := append(gz(text[:20000], gzip.BestCompression), gz(key[:20000], gzip.NoCompression)...)
	if Compressed(two) {
		t.Error("a second gzip member: called compressed")
	}
	// Ciphertext written as binary digits, and gzipped: it is random, as digits.
	bits := make([]byte, 0, 8*8192)
	for _, x := range key[:8192] {
		for i := range 8 {
			bits = append(bits, '0'+(x>>i)&1)
		}
	}
	if !Random(bits[:Sample]) {
		t.Error("ciphertext as binary digits is not random")
	}
	if Compressed(gz(bits, gzip.BestCompression)) {
		t.Error("ciphertext as binary digits, gzipped: called compressed")
	}
	// Deflate's stored blocks around ciphertext, under zlib too.
	var zs bytes.Buffer
	zsw, _ := zlib.NewWriterLevel(&zs, flate.NoCompression)
	zsw.Write(key)
	zsw.Close()
	if Compressed(zs.Bytes()) {
		t.Error("ciphertext in stored zlib blocks: called compressed")
	}
}
