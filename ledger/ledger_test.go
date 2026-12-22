package ledger

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/ark/chunk"
)

var ctx = context.Background()

var key = func() Key {
	pub, priv, _ := ed25519.GenerateKey(nil)
	return Key{Public: pub, Private: priv}
}()

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func open(t *testing.T, b Backend, asset string) *Ledger {
	t.Helper()
	l, err := Open(ctx, b, asset, key)
	must(t, err)
	return l
}

type verdict struct {
	Snapshot string  `json:"snapshot"`
	Score    float64 `json:"score"`
	Verdict  string  `json:"verdict"`
}

// fill appends n records, the third with evidence.
func fill(t *testing.T, l *Ledger, n int) {
	t.Helper()
	for i := range n {
		var ev map[string][]byte
		if i == 2 {
			ev = map[string][]byte{"sample.bin": bytes.Repeat([]byte{0xa5}, 5000), "report.json": []byte(`{"files":3}`), "empty": {}}
		}
		_, _, err := l.Append(ctx, KindVerdict, verdict{Snapshot: "s" + string(rune('0'+i)), Score: float64(i) / 10, Verdict: "clean"}, ev)
		must(t, err)
	}
}

func TestAppendedRecordsComeBackTheSameFromTheBackend(t *testing.T) {
	m := &Memory{}
	l := open(t, m, "files")
	if l.Len() != 0 || !l.Head().IsZero() {
		t.Fatal("a new ledger is not empty")
	}
	fill(t, l, 5)
	recs := l.Records()
	if len(recs) != 5 || recs[0].Seq != 1 || !recs[0].Prev.IsZero() || recs[4].Seq != 5 {
		t.Fatalf("%+v", recs)
	}
	for i := 1; i < len(recs); i++ {
		_, h, _ := l.Get(int64(i))
		if recs[i].Prev != h {
			t.Errorf("record %d names %s, the one before is %s", i+1, recs[i].Prev, h)
		}
	}
	line, _ := Encode(recs[4])
	if l.Head() != chunk.Sum(line) {
		t.Error("the head is not the hash of the last line")
	}

	again := open(t, m, "files")
	if again.Head() != l.Head() || len(again.Records()) != 5 {
		t.Fatal("reopened differently")
	}
	for i, r := range again.Records() {
		a, _ := Encode(r)
		b, _ := Encode(recs[i])
		if !bytes.Equal(a, b) {
			t.Errorf("record %d:\n%s\n%s", i+1, a, b)
		}
	}
	var v verdict
	must(t, again.Records()[3].Decode(&v))
	if v.Snapshot != "s3" || v.Score != 0.3 {
		t.Errorf("%+v", v)
	}
	if err := again.Records()[3].Decode(&struct{ Other int }{}); err == nil {
		t.Error("a body decoded into a type it does not fit")
	}

	got, err := again.Evidence(ctx, 3, "sample.bin")
	must(t, err)
	if !bytes.Equal(got, bytes.Repeat([]byte{0xa5}, 5000)) {
		t.Error("the evidence came back different")
	}
	if got, err := again.Evidence(ctx, 3, "empty"); err != nil || len(got) != 0 {
		t.Errorf("empty evidence: %q %v", got, err)
	}
	if _, err := again.Evidence(ctx, 3, "missing"); err == nil {
		t.Error("evidence the record does not name was returned")
	}
	if _, err := again.Evidence(ctx, 2, "sample.bin"); err == nil {
		t.Error("evidence of another record was returned")
	}
	v2, err := again.Verify(ctx)
	if err != nil || v2.Records != 5 || v2.Evidence != 3 || v2.Head != l.Head() {
		t.Errorf("%+v %v", v2, err)
	}
}

// The evidence is named by hash in the record, so the chain covers it: bytes
// changed where they are kept are noticed.
func TestChangedEvidenceIsNoticed(t *testing.T) {
	m := &Memory{}
	l := open(t, m, "files")
	fill(t, l, 3)
	ref := l.Records()[2].Evidence
	for _, e := range ref {
		if e.Name == "sample.bin" {
			m.evidence[e.Hash][100] ^= 1
		}
	}
	if _, err := l.Evidence(ctx, 3, "sample.bin"); err == nil {
		t.Error("changed evidence was returned")
	}
	if _, err := l.Verify(ctx); err == nil {
		t.Error("Verify passed changed evidence")
	}
}

func TestAForkIsRefused(t *testing.T) {
	m := &Memory{}
	l := open(t, m, "files")
	fill(t, l, 3)
	// A second writer, with the ledger as it was at two records, commits its own
	// third record at the same moment as the first's.
	other := NewChain("files", key)
	var lines [][]byte
	for _, s := range m.stored[:2] {
		lines = append(lines, s.Line)
	}
	must(t, other.Load(lines))
	r, line, _, err := other.Next(Record{Kind: KindNote, Body: json.RawMessage(`{"text":"me too"}`)}, time.Now())
	must(t, err)
	if r.Seq != 3 {
		t.Fatal(r.Seq)
	}
	m.Inject(3, line, nil)
	if _, err := Open(ctx, m, "files", key); !errors.Is(err, ErrForked) {
		t.Fatalf("a forked ledger opened: %v", err)
	}
	if err := l.Refresh(ctx); !errors.Is(err, ErrForked) {
		t.Fatalf("a refresh took a forked ledger: %v", err)
	}
	// The same record kept twice (a commit retried) is not a fork.
	m2 := &Memory{}
	l2 := open(t, m2, "files")
	fill(t, l2, 3)
	m2.Inject(3, m2.stored[2].Line, map[string][]byte{"sample.bin": bytes.Repeat([]byte{0xa5}, 5000), "report.json": []byte(`{"files":3}`), "empty": {}})
	if _, err := Open(ctx, m2, "files", key); err != nil {
		t.Fatalf("a record kept twice: %v", err)
	}
}

// A second writer that appends after the first is turned away, and appends once
// it has read what the first wrote.
func TestASecondWriterIsTurnedAway(t *testing.T) {
	m := &Memory{}
	a := open(t, m, "files")
	b := open(t, m, "files")
	fill(t, a, 2)
	if _, _, err := b.Append(ctx, KindNote, map[string]string{"text": "late"}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("a writer that had not seen two records appended: %v", err)
	}
	must(t, b.Refresh(ctx))
	r, _, err := b.Append(ctx, KindNote, map[string]string{"text": "after reading"}, nil)
	if err != nil || r.Seq != 3 || r.Prev != a.Head() {
		t.Fatalf("%+v %v", r, err)
	}
	if b.Len() != 3 || open(t, m, "files").Len() != 3 {
		t.Error("the third record is not kept")
	}
}

func TestALedgerWithAGapOrAChangedRecordIsRefused(t *testing.T) {
	cases := map[string]func(m *Memory){
		"a record missing": func(m *Memory) { m.stored = append(m.stored[:1], m.stored[2:]...) },
		"a body changed": func(m *Memory) {
			m.stored[1].Line = bytes.Replace(m.stored[1].Line, []byte(`"score":0.1`), []byte(`"score":0.9`), 1)
		},
		"a record of another asset": func(m *Memory) {
			m.stored[0].Line = bytes.Replace(m.stored[0].Line, []byte(`"asset":"files"`), []byte(`"asset":"other"`), 1)
		},
		"evidence dropped":    func(m *Memory) { m.stored[2].Evidence = map[string]Hash{} },
		"evidence added":      func(m *Memory) { m.stored[1].Evidence = map[string]Hash{"x": chunk.Sum([]byte("x"))} },
		"a record at place 0": func(m *Memory) { m.stored[0].Seq = 0 },
		"two records swapped": func(m *Memory) {
			m.stored[0].Seq, m.stored[1].Seq = 2, 1
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			m := &Memory{}
			fill(t, open(t, m, "files"), 4)
			change(m)
			if _, err := Open(ctx, m, "files", key); err == nil {
				t.Fatal("opened")
			}
		})
	}
}

// Nothing after the last record vouches for it, but its signature does: changed,
// it is refused like any other.
func TestAChangeToTheLastRecordIsRefused(t *testing.T) {
	m := &Memory{}
	l := open(t, m, "files")
	fill(t, l, 4)
	m.stored[3].Line = bytes.Replace(m.stored[3].Line, []byte(`"score":0.3`), []byte(`"score":0.1`), 1)
	if _, err := Open(ctx, m, "files", key); !errors.Is(err, ErrSignature) {
		t.Fatalf("a changed last record: %v", err)
	}
	if err := l.Refresh(ctx); err == nil {
		t.Fatal("a refresh took the changed last record")
	}
}

// Every record is signed by the control plane's key: one added by anyone else,
// however well it fits the chain, stops the ledger; and a ledger opened without the
// private key can be read and not added to.
func TestRecordsMustBeSignedByTheControlPlane(t *testing.T) {
	m := &Memory{}
	l := open(t, m, "files")
	fill(t, l, 2)
	_, other, _ := ed25519.GenerateKey(nil)
	forged := NewChain("files", Key{Public: key.Public, Private: other})
	var lines [][]byte
	for _, s := range m.stored {
		lines = append(lines, s.Line)
	}
	must(t, forged.Load(lines))
	if _, _, _, err := forged.Next(Record{Kind: KindApproval, Body: []byte(`{"approved":true}`)}, time.Now()); !errors.Is(err, ErrSignature) {
		t.Fatalf("a chain signed a record with another key: %v", err)
	}
	// Signed by another key, with the right number and the right hash before it.
	_, h2, _ := l.Get(2)
	r, err := Signed(Record{Seq: 3, Prev: h2, At: time.Now().UTC(), Asset: "files", Kind: KindApproval, Body: []byte(`{"approved":true}`)}, other)
	must(t, err)
	line, err := Encode(r)
	must(t, err)
	m.Inject(3, line, nil)
	if _, err := Open(ctx, m, "files", key); !errors.Is(err, ErrSignature) {
		t.Fatalf("a record signed by another key: %v", err)
	}
	// Not signed at all.
	r.Sig = nil
	line, _ = Encode(r)
	m.stored[2].Line = line
	if _, err := Open(ctx, m, "files", key); !errors.Is(err, ErrSignature) {
		t.Fatalf("a record not signed: %v", err)
	}
	m.stored = m.stored[:2]
	reader, err := Open(ctx, m, "files", Key{Public: key.Public})
	must(t, err)
	if reader.Len() != 2 {
		t.Fatal(reader.Len())
	}
	if _, _, err := reader.Append(ctx, KindNote, map[string]string{}, nil); err == nil {
		t.Error("appended without the private key")
	}
	if _, err := Open(ctx, m, "files", Key{}); err == nil {
		t.Error("opened without any key")
	}
}

func TestRecordsAreInTimeOrderEvenIfTheClockGoesBack(t *testing.T) {
	l := open(t, &Memory{}, "files")
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	l.Now = func() time.Time { return now }
	fill(t, l, 1)
	now = now.Add(-time.Hour)
	fill(t, l, 1)
	recs := l.Records()
	if recs[1].At.Before(recs[0].At) {
		t.Errorf("record 2 at %v, before record 1 at %v", recs[1].At, recs[0].At)
	}
	now = time.Date(2026, 12, 22, 18, 0, 0, 0, time.FixedZone("IST", 5*3600+1800))
	fill(t, l, 1)
	if at := l.Records()[2].At; at.Location() != time.UTC || !at.Equal(now) {
		t.Errorf("at %v", at)
	}
}

func TestAppendRefusesWhatCannotBeKept(t *testing.T) {
	l := open(t, &Memory{}, "files")
	cases := map[string]struct {
		kind Kind
		body any
		ev   map[string][]byte
	}{
		"an unknown kind":       {"opinion", map[string]int{"a": 1}, nil},
		"a body that is a list": {KindNote, []int{1}, nil},
		"a body that is null":   {KindNote, nil, nil},
		"raw JSON that is bad":  {KindNote, json.RawMessage(`{"a":`), nil},
		"evidence badly named":  {KindNote, map[string]int{}, map[string][]byte{"../x": {1}}},
		"evidence too big":      {KindNote, map[string]int{}, map[string][]byte{"big": make([]byte, chunk.Max+1)}},
		"a body over the limit": {KindNote, map[string]string{"text": strings.Repeat("x", MaxLine)}, nil},
	}
	for name, c := range cases {
		if _, _, err := l.Append(ctx, c.kind, c.body, c.ev); err == nil {
			t.Errorf("%s: appended", name)
		}
	}
	if l.Len() != 0 {
		t.Errorf("%d records after refusals", l.Len())
	}
	many := map[string][]byte{}
	for i := range MaxEvidence + 1 {
		many["e"+string(rune('a'+i%26))+string(rune('a'+i/26))] = []byte{1}
	}
	if _, _, err := l.Append(ctx, KindNote, map[string]int{}, many); err == nil {
		t.Error("too many pieces of evidence")
	}
}

func TestParseTakesOnlyTheCanonicalForm(t *testing.T) {
	l := open(t, &Memory{}, "files")
	fill(t, l, 2)
	r := l.Records()[1]
	line, _ := Encode(r)
	if _, err := Parse(line); err != nil {
		t.Fatal(err)
	}
	s := string(line)
	bad := map[string]string{
		"a space":            strings.Replace(s, `"seq":2`, `"seq": 2`, 1),
		"fields reordered":   `{"prev":"` + r.Prev.String() + `",` + strings.Replace(s[1:], `"prev":"`+r.Prev.String()+`",`, "", 1),
		"an unknown field":   strings.Replace(s, `{"seq"`, `{"x":1,"seq"`, 1),
		"a zone offset":      strings.Replace(s, "Z\"", "+00:00\"", 1),
		"uppercase hex":      strings.Replace(s, r.Prev.String(), strings.ToUpper(r.Prev.String()), 1),
		"a trailing newline": s + "\n",
		"two records":        s + s,
		"a kind unknown":     strings.Replace(s, `"kind":"verdict"`, `"kind":"guess"`, 1),
		"no previous hash":   strings.Replace(s, r.Prev.String(), strings.Repeat("0", 64), 1),
		"place zero":         strings.Replace(s, `"seq":2`, `"seq":0`, 1),
		"a body not compact": strings.Replace(s, `{"snapshot"`, `{ "snapshot"`, 1),
		"a bad asset name":   strings.Replace(s, `"asset":"files"`, `"asset":"Files/x"`, 1),
		"a time not in UTC":  strings.Replace(s, "Z\"", "+05:30\"", 1),
	}
	for name, b := range bad {
		if _, err := Parse([]byte(b)); err == nil {
			t.Errorf("%s: parsed\n%s", name, b)
		}
	}
	first, _ := Encode(l.Records()[0])
	if _, err := Parse(bytes.Replace(first, []byte(`"prev":"`+strings.Repeat("0", 64)), []byte(`"prev":"`+r.Prev.String()), 1)); err == nil {
		t.Error("a first record that names one before it")
	}
}

func TestAnHTMLCharacterInABodyIsKeptCanonically(t *testing.T) {
	m := &Memory{}
	l := open(t, m, "files")
	r, _, err := l.Append(ctx, KindNote, json.RawMessage(`{"text":"<script>&</script>"}`), nil)
	must(t, err)
	var v struct{ Text string }
	must(t, r.Decode(&v))
	if v.Text != "<script>&</script>" {
		t.Errorf("%q", v.Text)
	}
	if open(t, m, "files").Head() != l.Head() {
		t.Error("reopened with another head")
	}
}

func TestALedgerIsOneAssetsAndInTimeOrder(t *testing.T) {
	m := &Memory{}
	fill(t, open(t, m, "files"), 3)
	if _, err := Open(ctx, m, "photos", key); err == nil {
		t.Error("the ledger of files opened as the ledger of photos")
	}

	// A record dated before the one it follows, chained correctly.
	c := NewChain("files", key)
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	r1, l1, h1, err := c.Next(Record{Kind: KindNote, Body: []byte(`{}`)}, t0)
	must(t, err)
	c.Add(r1, h1)
	if _, _, _, err := c.Next(Record{Kind: KindNote, Body: []byte(`{}`), At: t0.Add(-time.Minute)}, t0); err == nil {
		t.Error("Next took a record dated before the last")
	}
	back, err := Signed(Record{Seq: 2, Prev: h1, At: t0.Add(-time.Minute), Asset: "files", Kind: KindNote, Body: []byte(`{}`)}, key.Private)
	must(t, err)
	l2, err := Encode(back)
	must(t, err)
	if err := NewChain("files", key).Load([][]byte{l1, l2}); err == nil {
		t.Error("a chain going back in time was loaded")
	}
	if _, err := Encode(Record{Seq: 1, At: time.Now().In(time.FixedZone("IST", 19800)), Asset: "files", Kind: KindNote, Body: []byte(`{}`)}); err == nil {
		t.Error("a record dated outside UTC was encoded")
	}
}

func TestARecordKeptTwiceWithDifferentEvidenceIsRefused(t *testing.T) {
	m := &Memory{}
	fill(t, open(t, m, "files"), 3)
	m.Inject(3, m.stored[2].Line, map[string][]byte{"sample.bin": []byte("something else")})
	if _, err := Open(ctx, m, "files", key); err == nil || !strings.Contains(err.Error(), "kept twice with different evidence") {
		t.Fatalf("%v", err)
	}
}
