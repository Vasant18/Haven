package measure

import (
	"archive/zip"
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
	var zp bytes.Buffer
	za := zip.NewWriter(&zp)
	f, _ := za.Create("log.txt")
	f.Write(text)
	za.Close()

	compressed := map[string][]byte{
		"gzip of text":            gz(text, gzip.DefaultCompression),
		"gzip of text, the start": gz(text, gzip.BestCompression)[:600],
		"zlib of text":            zl.Bytes(),
		"zip of text":             zp.Bytes(),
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
	// Deflate's stored blocks around ciphertext, under zlib too.
	var zs bytes.Buffer
	zsw, _ := zlib.NewWriterLevel(&zs, flate.NoCompression)
	zsw.Write(key)
	zsw.Close()
	if Compressed(zs.Bytes()) {
		t.Error("ciphertext in stored zlib blocks: called compressed")
	}
}
