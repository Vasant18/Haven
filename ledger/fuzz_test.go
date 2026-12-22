package ledger

import (
	"bytes"
	"testing"

	"github.com/Vasant18/ark/manifest"
)

// Whatever a line holds, Parse either refuses it or returns a record that encodes
// back to exactly that line.
func FuzzParse(f *testing.F) {
	l, _ := Open(ctx, &Memory{}, "files", key)
	for i := range 3 {
		var ev map[string][]byte
		if i == 2 {
			ev = map[string][]byte{"a": {1}, "b": {}}
		}
		r, _, err := l.Append(ctx, KindVerdict, map[string]any{"n": i, "note": "<&>"}, ev)
		if err != nil {
			f.Fatal(err)
		}
		line, _ := Encode(r)
		f.Add(line)
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"seq":1}`))
	f.Fuzz(func(t *testing.T, line []byte) {
		r, err := Parse(line)
		if err != nil {
			return
		}
		again, err := Encode(r)
		if err != nil || !bytes.Equal(again, line) {
			t.Fatalf("parsed, but encodes to %q (%v)", again, err)
		}
	})
}

// A manifest in the ledger's set is read as one record and its evidence, or refused.
func FuzzParseManifest(f *testing.F) {
	f.Add([]byte(`{"version":1,"entries":[{"path":"e","kind":"dir","mode":320},{"path":"e/000000000001","kind":"dir","mode":320},{"path":"e/000000000001/x","kind":"file","mode":256,"size":1,"chunks":["` + string(bytes.Repeat([]byte("a"), 64)) + `"]},{"path":"r","kind":"dir","mode":320},{"path":"r/000000000001","kind":"file","mode":256,"size":5,"chunks":["` + string(bytes.Repeat([]byte("b"), 64)) + `"]}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := manifest.Decode(raw)
		if err != nil {
			return
		}
		recs, err := parseManifest(m)
		if err != nil {
			return
		}
		for i, r := range recs {
			if r.seq < 1 || r.line.IsZero() || i > 0 && r.seq != recs[i-1].seq+1 {
				t.Fatalf("record %d in chunk %s, after %v", r.seq, r.line, recs[:i])
			}
			for name := range r.evidence {
				if checkEvidenceName(name) != nil {
					t.Fatalf("evidence named %q", name)
				}
			}
		}
	})
}
