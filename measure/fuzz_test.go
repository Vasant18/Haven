package measure

import "testing"

// The measures read bytes an attacker writes: none of them may fail on any.
func FuzzMeasures(f *testing.F) {
	f.Add([]byte("plain text, plain text"))
	f.Add([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{0x78, 0x9c, 3, 0, 0, 0, 0, 1})
	f.Add([]byte("BZh91AY&SY"))
	f.Fuzz(func(t *testing.T, b []byte) {
		Random(b)
		Entropy(b)
		Compressed(b)
		Format(b)
	})
}
