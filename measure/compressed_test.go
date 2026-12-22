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
	// Ciphertext in the gzip header's Extra field, then a little real text.
	var hx bytes.Buffer
	hz := gzip.NewWriter(&hx)
	hz.Header.Extra = key[:60000]
	hz.Write(text[:4000])
	hz.Close()
	if Compressed(hx.Bytes()[:min(hx.Len(), Sample)]) {
		t.Error("ciphertext in the header's Extra field: called compressed")
	}
	var hn bytes.Buffer
	hnz := gzip.NewWriter(&hn)
	hnz.Header.Comment = string(bytes.Repeat([]byte("x"), 300))
	hnz.Write(text)
	hnz.Close()
	if Compressed(hn.Bytes()[:min(hn.Len(), Sample)]) {
		t.Error("a gzip header with a long comment: called compressed")
	}
	// Ciphertext in blocks a little over two kilobytes, each between zeros, so that
	// no window of 4 KiB at a half's step would be all ciphertext.
	var blocks bytes.Buffer
	bz, _ := gzip.NewWriterLevel(&blocks, gzip.BestCompression)
	for i := range 12 {
		bz.Write(make([]byte, 2048+512))
		bz.Write(key[i*2300 : (i+1)*2300])
	}
	bz.Close()
	if Compressed(blocks.Bytes()[:min(blocks.Len(), Sample)]) {
		t.Error("ciphertext in blocks between zeros: called compressed")
	}
	// The same between text, which has no runs to cut out.
	var mixed bytes.Buffer
	mz, _ := gzip.NewWriterLevel(&mixed, gzip.BestCompression)
	for i := range 12 {
		mz.Write(text[i*2560 : (i+1)*2560])
		mz.Write(key[i*2300 : (i+1)*2300])
	}
	mz.Write(text[:3000])
	mz.Close()
	if Compressed(mixed.Bytes()[:min(mixed.Len(), Sample)]) {
		t.Error("ciphertext in blocks between text: called compressed")
	}
	// Blocks of a kilobyte placed half way across a kilobyte's grid, between text:
	// each aligned window is half ciphertext, an overlapping one is all of it.
	var grid bytes.Buffer
	gw, _ := gzip.NewWriterLevel(&grid, gzip.BestCompression)
	at := 0
	for i := range 10 {
		next := i*4096 + 512
		gw.Write(text[at:next])
		gw.Write(key[i*1024 : (i+1)*1024])
		at = next + 1024
	}
	gw.Write(text[at : at+3000])
	gw.Close()
	if Compressed(grid.Bytes()[:min(grid.Len(), Sample)]) {
		t.Error("ciphertext in blocks off the grid: called compressed")
	}
	// Pieces shorter than a window, between runs of zeros.
	var pieces bytes.Buffer
	pw, _ := gzip.NewWriterLevel(&pieces, gzip.BestCompression)
	for i := range 30 {
		pw.Write(make([]byte, 2048))
		pw.Write(key[i*700 : (i+1)*700])
	}
	pw.Write(make([]byte, 2048))
	pw.Close()
	if Compressed(pieces.Bytes()[:min(pieces.Len(), Sample)]) {
		t.Error("ciphertext in short pieces between zeros: called compressed")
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
