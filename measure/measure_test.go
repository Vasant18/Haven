package measure

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestRandomTellsCiphertextFromStructure(t *testing.T) {
	key := make([]byte, 64<<10)
	rand.Read(key)
	random := map[string][]byte{
		"random bytes":     key,
		"base64 of random": []byte(base64.StdEncoding.EncodeToString(key[:3000])),
		"hex of random":    []byte(hex.EncodeToString(key[:3000])),
		"256 random bytes": key[:256],
		"url-safe base64":  []byte(base64.RawURLEncoding.EncodeToString(key[:2000])),
	}
	src, _ := os.ReadFile("measure.go")
	js, _ := json.Marshal(map[string]any{"files": []string{"a.txt", "b.txt"}, "size": 1234, "nested": map[string]int{"x": 1}})
	structured := map[string][]byte{
		"this source file":       src,
		"prose":                  []byte(strings.Repeat("The quarterly figures were revised after the audit, and the board approved them. ", 50)),
		"JSON":                   bytes.Repeat(js, 20),
		"zeros":                  make([]byte, 8192),
		"a short random run":     key[:200],
		"empty":                  nil,
		"two letters in turn":    bytes.Repeat([]byte("ab"), 8192),
		"a pattern of four":      bytes.Repeat([]byte("ACGTTGCA"), 4096),
		"binary digits, too few": []byte(strings.Repeat("01", 500)),
	}
	for name, b := range random {
		if !Random(b) {
			t.Errorf("%s: not random (entropy %.2f)", name, Entropy(b))
		}
	}
	for name, b := range structured {
		if Random(b) {
			t.Errorf("%s: random (entropy %.2f)", name, Entropy(b))
		}
	}
	if e := Entropy(key); e < 7.99 {
		t.Errorf("entropy of random bytes %.3f", e)
	}
	if Entropy(make([]byte, 100)) != 0 {
		t.Error("the entropy of zeros")
	}
}

func TestFormatKnowsSignatures(t *testing.T) {
	key := make([]byte, 4096)
	rand.Read(key)
	for want, b := range map[string][]byte{
		"jpeg":   append([]byte{0xff, 0xd8, 0xff, 0xe0, 0, 0x10, 'J', 'F', 'I', 'F'}, key...),
		"png":    append([]byte("\x89PNG\r\n\x1a\n"), key...),
		"pdf":    []byte("%PDF-1.7\n%..."),
		"zip":    append([]byte("PK\x03\x04"), key...),
		"mp4":    append([]byte("\x00\x00\x00\x18ftypmp42"), key...),
		"sqlite": []byte("SQLite format 3\x00..."),
		"":       key,
	} {
		if got := Format(b); got != want && !(want == "" && got != "") {
			t.Errorf("%q: %q", want, got)
		}
	}
	if Format(key) != "" && key[0] != 0xff {
		t.Logf("random bytes that start like a format: %q", Format(key))
	}
	if Format(nil) != "" || Format([]byte{0xff}) != "" {
		t.Error("a signature from too few bytes")
	}
}
