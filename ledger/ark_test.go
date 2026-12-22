package ledger

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/ark/meta"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/internal/arktest"
)

func arkLedger(t *testing.T, c *arktest.Cluster, name string, lock time.Duration) (*Ledger, *ARK) {
	t.Helper()
	b, err := NewARK(ctx, c.Conn(), asset.LedgerSet(name), ARKOptions{Lock: lock})
	must(t, err)
	return open(t, b, name), b
}

// The ledger kept in ARK: appended, then read back by another process from the
// catalog alone, the same, evidence and all, with a storage node down.
func TestALedgerInARKIsReopenedFromTheCatalogAlone(t *testing.T) {
	c := arktest.New(t, 4, arktest.Options{})
	l, _ := arkLedger(t, c, "files", 24*time.Hour)
	fill(t, l, 6)
	head := l.Head()

	c.Kill(c.Nodes[2])
	again, _ := arkLedger(t, c, "files", 0)
	if again.Head() != head || again.Len() != 6 {
		t.Fatalf("reopened with %d records, head %s (was 6, %s)", again.Len(), again.Head(), head)
	}
	for i, r := range again.Records() {
		a, _ := Encode(r)
		b, _ := Encode(l.Records()[i])
		if !bytes.Equal(a, b) {
			t.Errorf("record %d differs", i+1)
		}
	}
	v, err := again.Verify(ctx)
	if err != nil || v.Records != 6 || v.Evidence != 3 {
		t.Fatalf("%+v %v", v, err)
	}
	got, err := again.Evidence(ctx, 3, "sample.bin")
	if err != nil || !bytes.Equal(got, bytes.Repeat([]byte{0xa5}, 5000)) {
		t.Fatalf("evidence: %v", err)
	}
	// Each record is its own backup in the tail, numbered by its file count, until
	// a segment is due.
	bs, err := c.Meta.Backups(ctx, asset.LedgerSet("files")+"/tail")
	must(t, err)
	if len(bs) != 6 {
		t.Fatalf("%d backups in the tail", len(bs))
	}
	if segs, _ := c.Meta.Backups(ctx, asset.LedgerSet("files")); len(segs) != 0 {
		t.Fatalf("%d segments before one was due", len(segs))
	}
	// The chunk holding a record's line is named by the record's hash.
	if c.Held(head) < 2 {
		t.Errorf("the last record's line is on %d nodes", c.Held(head))
	}
}

// A record, once committed, is locked: it cannot be forgotten, and the set's lock
// cannot be shortened.
func TestLedgerRecordsAreLocked(t *testing.T) {
	c := arktest.New(t, 3, arktest.Options{})
	l, b := arkLedger(t, c, "files", 48*time.Hour)
	fill(t, l, 2)
	must(t, b.Compact(ctx))
	segs, err := c.Meta.Backups(ctx, asset.LedgerSet("files"))
	must(t, err)
	tails, err := c.Meta.Backups(ctx, asset.LedgerSet("files")+"/tail")
	must(t, err)
	if len(segs) != 1 || segs[0].Files != 2 || len(tails) != 2 {
		t.Fatalf("%d segments, %d in the tail", len(segs), len(tails))
	}
	for _, b := range append(segs, tails...) {
		if b.LockUntil.Before(time.Now().Add(23 * time.Hour)) {
			t.Errorf("backup %s is locked until %v", b.ID, b.LockUntil)
		}
		if err := c.Meta.Forget(ctx, b.Set, b.ID); !errors.Is(err, meta.ErrLocked) {
			t.Errorf("forgetting a ledger record: %v", err)
		}
	}
	if segs[0].LockUntil.Before(time.Now().Add(47 * time.Hour)) {
		t.Errorf("the segment is locked until %v", segs[0].LockUntil)
	}
	if err := c.Meta.SetPolicy(ctx, asset.LedgerSet("files"), meta.Policy{Lock: time.Hour}); err == nil {
		t.Error("the ledger's lock was shortened")
	}
	// Asking for a shorter lock when opening leaves the longer one.
	_, _ = arkLedger(t, c, "files", time.Hour)
	pols, err := c.Meta.Policies(ctx)
	must(t, err)
	if pols[asset.LedgerSet("files")].Lock != 48*time.Hour {
		t.Errorf("lock %v", pols[asset.LedgerSet("files")].Lock)
	}
}

func TestASecondWriterOnARKIsTurnedAwayAndARaceIsAFork(t *testing.T) {
	c := arktest.New(t, 3, arktest.Options{})
	a, _ := arkLedger(t, c, "files", 0)
	b, _ := arkLedger(t, c, "files", 0)
	fill(t, a, 2)
	if _, _, err := b.Append(ctx, KindNote, map[string]string{"text": "late"}, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("a writer behind appended: %v", err)
	}
	must(t, b.Refresh(ctx))
	if b.Len() != 2 {
		t.Fatal(b.Len())
	}

	// Two writers that look at the catalog at the same moment both commit record
	// 3. What follows is a fork, refused by everyone who reads the ledger.
	r, line, _, err := b.chain.Next(Record{Kind: KindNote, Body: []byte(`{"text":"raced"}`)}, time.Now())
	must(t, err)
	fill(t, a, 1)
	lh := chunk.Sum(line)
	_, err = c.Conn().Commit(ctx, asset.LedgerSet("files")+"/tail", []manifest.Entry{{Path: recordPath(r.Seq), Kind: manifest.File, Mode: 0o400, Size: int64(len(line)), Chunks: []chunk.Hash{lh}}},
		map[chunk.Hash][]byte{lh: line}, int(r.Seq), int64(len(line)))
	must(t, err)
	if _, err := Open(ctx, mustARK(t, c, "files"), "files", key); !errors.Is(err, ErrForked) {
		t.Fatalf("a forked ledger opened: %v", err)
	}
	if err := a.Refresh(ctx); !errors.Is(err, ErrForked) {
		t.Fatalf("a refresh took a fork: %v", err)
	}
}

func mustARK(t *testing.T, c *arktest.Cluster, name string) *ARK {
	t.Helper()
	b, err := NewARK(ctx, c.Conn(), asset.LedgerSet(name), ARKOptions{})
	must(t, err)
	return b
}

// What is in the ledger's set is Haven's alone: a backup of anything else in it, or
// a record with evidence that is not its own, is refused.
func TestForeignBackupsInTheLedgersSetAreRefused(t *testing.T) {
	type commit struct {
		entries []manifest.Entry
		data    map[chunk.Hash][]byte
		files   int
		why     string
		tail    bool
	}
	line := func(t *testing.T) []byte {
		l := open(t, &Memory{}, "files")
		r, _, err := l.Append(ctx, KindNote, map[string]string{"text": "one"}, nil)
		must(t, err)
		b, _ := Encode(r)
		return b
	}
	cases := map[string]func(t *testing.T, c *arktest.Cluster) commit{
		"a directory backed up into it": func(t *testing.T, c *arktest.Cluster) commit {
			d := t.TempDir()
			must(t, os.WriteFile(filepath.Join(d, "x.txt"), []byte("hello"), 0o644))
			cl, err := c.Conn().Chunks(ctx)
			must(t, err)
			_, err = c.Meta.Backup(ctx, cl, asset.LedgerSet("files"), d)
			must(t, err)
			return commit{why: `an entry "x.txt" in a ledger's set`}
		},
		"a record with another's evidence": func(t *testing.T, c *arktest.Cluster) commit {
			ln := line(t)
			lh, eh := chunk.Sum(ln), chunk.Sum([]byte("x"))
			return commit{[]manifest.Entry{
				{Path: recordPath(1), Kind: manifest.File, Mode: 0o400, Size: int64(len(ln)), Chunks: []chunk.Hash{lh}},
				{Path: evidencePath(2, "x"), Kind: manifest.File, Mode: 0o400, Size: 1, Chunks: []chunk.Hash{eh}},
			}, map[chunk.Hash][]byte{lh: ln, eh: []byte("x")}, 1, "evidence x of record 2, which this backup does not hold", false}
		},
		"two records in one backup": func(t *testing.T, c *arktest.Cluster) commit {
			ln := line(t)
			lh := chunk.Sum(ln)
			return commit{[]manifest.Entry{
				{Path: recordPath(1), Kind: manifest.File, Mode: 0o400, Size: int64(len(ln)), Chunks: []chunk.Hash{lh}},
				{Path: recordPath(2), Kind: manifest.File, Mode: 0o400, Size: int64(len(ln)), Chunks: []chunk.Hash{lh}},
			}, map[chunk.Hash][]byte{lh: ln}, 2, "2 records in a backup of the tail", true}
		},
		"a segment with a gap": func(t *testing.T, c *arktest.Cluster) commit {
			ln := line(t)
			lh := chunk.Sum(ln)
			return commit{[]manifest.Entry{
				{Path: recordPath(1), Kind: manifest.File, Mode: 0o400, Size: int64(len(ln)), Chunks: []chunk.Hash{lh}},
				{Path: recordPath(3), Kind: manifest.File, Mode: 0o400, Size: int64(len(ln)), Chunks: []chunk.Hash{lh}},
			}, map[chunk.Hash][]byte{lh: ln}, 3, "records 1 to 3 with a gap", false}
		},
		"a count in the catalog that is not the last record's": func(t *testing.T, c *arktest.Cluster) commit {
			ln := line(t)
			lh := chunk.Sum(ln)
			return commit{[]manifest.Entry{{Path: recordPath(1), Kind: manifest.File, Mode: 0o400, Size: int64(len(ln)), Chunks: []chunk.Hash{lh}}},
				map[chunk.Hash][]byte{lh: ln}, 9, "the catalog numbers it 9", true}
		},
		"a record path spelled another way": func(t *testing.T, c *arktest.Cluster) commit {
			ln := line(t)
			lh := chunk.Sum(ln)
			return commit{[]manifest.Entry{{Path: "r/1", Kind: manifest.File, Mode: 0o400, Size: int64(len(ln)), Chunks: []chunk.Hash{lh}}},
				map[chunk.Hash][]byte{lh: ln}, 1, `an entry "r/1" that is not a record`, false}
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			c := arktest.New(t, 3, arktest.Options{})
			cm := build(t, c)
			if cm.entries != nil {
				set := asset.LedgerSet("files")
				if cm.tail {
					set += "/tail"
				}
				_, err := c.Conn().Commit(ctx, set, cm.entries, cm.data, cm.files, 1)
				must(t, err)
			}
			_, err := Open(ctx, mustARK(t, c, "files"), "files", key)
			if err == nil || !strings.Contains(err.Error(), cm.why) {
				t.Fatalf("opened, or refused for another reason than %q: %v", cm.why, err)
			}
		})
	}
}

// Records go to the tail and are written as segments; the tail's backups that a
// segment covers are forgotten once their lock ends, and the ledger reads the same
// from segments alone.
func TestSegmentsTakeOverFromTheTail(t *testing.T) {
	c := arktest.New(t, 3, arktest.Options{})
	b, err := NewARK(ctx, c.Conn(), asset.LedgerSet("files"), ARKOptions{Lock: time.Hour, TailLock: time.Second, SegmentRecords: 4})
	must(t, err)
	l := open(t, b, "files")
	fill(t, l, 10)
	head := l.Head()
	segs, err := c.Meta.Backups(ctx, asset.LedgerSet("files"))
	must(t, err)
	if len(segs) != 2 || segs[0].Files != 4 || segs[1].Files != 8 {
		t.Fatalf("segments %+v", segs)
	}
	// Once the tail's locks have ended, a segment's tail backups are forgotten.
	time.Sleep(1100 * time.Millisecond)
	must(t, b.Compact(ctx))
	if err := b.CompactErr(); err != nil {
		t.Fatal(err)
	}
	tails, err := c.Meta.Backups(ctx, asset.LedgerSet("files")+"/tail")
	must(t, err)
	if len(tails) != 0 {
		t.Fatalf("%d backups left in the tail after the last segment", len(tails))
	}
	segs, _ = c.Meta.Backups(ctx, asset.LedgerSet("files"))
	if len(segs) != 3 || segs[2].Files != 10 {
		t.Fatalf("segments %+v", segs)
	}
	again, _ := arkLedger(t, c, "files", 0)
	if again.Head() != head || again.Len() != 10 {
		t.Fatalf("from segments alone: %d records, head %s", again.Len(), again.Head())
	}
	if v, err := again.Verify(ctx); err != nil || v.Evidence != 3 {
		t.Fatalf("%+v %v", v, err)
	}
}

// A segment is due by age too: a ledger that gets one record an hour is not left
// in the tail for 64 hours. The age of what is waiting survives a restart.
func TestASegmentIsWrittenWhenTheOldestRecordIsOld(t *testing.T) {
	c := arktest.New(t, 3, arktest.Options{})
	now := time.Now()
	clock := func() time.Time { return now }
	b, err := NewARK(ctx, c.Conn(), asset.LedgerSet("files"), ARKOptions{Now: clock})
	must(t, err)
	fill(t, open(t, b, "files"), 2)
	segments := func() []meta.Backup {
		segs, err := c.Meta.Backups(ctx, asset.LedgerSet("files"))
		must(t, err)
		return segs
	}
	if len(segments()) != 0 {
		t.Fatal("a segment before one was due")
	}
	// Reopened with two records waiting: they are minutes old, not ages.
	b2, err := NewARK(ctx, c.Conn(), asset.LedgerSet("files"), ARKOptions{Now: clock})
	must(t, err)
	l2 := open(t, b2, "files")
	fill(t, l2, 1)
	if segs := segments(); len(segs) != 0 {
		t.Fatalf("a segment straight after reopening: %+v", segs)
	}
	now = now.Add(61 * time.Minute)
	fill(t, l2, 1)
	if segs := segments(); len(segs) != 1 || segs[0].Files != 4 {
		t.Fatalf("segments %+v", segs)
	}
}

// A tail record forgotten before a segment held it leaves a gap, and the ledger
// does not open: loud, not silent.
func TestATailRecordForgottenTooSoonStopsTheLedger(t *testing.T) {
	c := arktest.New(t, 3, arktest.Options{})
	b, err := NewARK(ctx, c.Conn(), asset.LedgerSet("files"), ARKOptions{TailLock: time.Second})
	must(t, err)
	l := open(t, b, "files")
	fill(t, l, 3)
	time.Sleep(1100 * time.Millisecond)
	tails, _ := c.Meta.Backups(ctx, asset.LedgerSet("files")+"/tail")
	for _, bk := range tails {
		if bk.Files == 2 {
			must(t, c.Meta.Forget(ctx, bk.Set, bk.ID))
		}
	}
	if _, err := Open(ctx, mustARK(t, c, "files"), "files", key); err == nil || !strings.Contains(err.Error(), "not whole") {
		t.Fatalf("%v", err)
	}
}

func TestAReadOnlyLedgerChangesNothing(t *testing.T) {
	c := arktest.New(t, 3, arktest.Options{})
	l, _ := arkLedger(t, c, "files", time.Hour)
	fill(t, l, 2)
	before, err := c.Meta.Policies(ctx)
	must(t, err)
	b, err := NewARK(ctx, c.Conn(), asset.LedgerSet("files"), ARKOptions{ReadOnly: true, Lock: 48 * time.Hour, TailLock: 72 * time.Hour})
	must(t, err)
	r := open(t, b, "files")
	if r.Len() != 2 || r.Head() != l.Head() {
		t.Fatal("read differently")
	}
	if _, _, err := r.Append(ctx, KindNote, map[string]string{}, nil); err == nil {
		t.Error("appended to a ledger opened to be read")
	}
	must(t, r.Compact(ctx))
	after, _ := c.Meta.Policies(ctx)
	if after[asset.LedgerSet("files")] != before[asset.LedgerSet("files")] || after[asset.LedgerSet("files")+"/tail"] != before[asset.LedgerSet("files")+"/tail"] {
		t.Errorf("policies changed: %+v -> %+v", before, after)
	}
}

// A writer forgets only the tail backups its own segments cover: a record another
// writer appended, which it has not read, stays.
func TestCompactionLeavesAnotherWritersRecords(t *testing.T) {
	c := arktest.New(t, 3, arktest.Options{})
	opts := ARKOptions{TailLock: time.Second, SegmentRecords: 1000}
	a, err := NewARK(ctx, c.Conn(), asset.LedgerSet("files"), opts)
	must(t, err)
	la := open(t, a, "files")
	fill(t, la, 2)
	must(t, a.Compact(ctx))
	b, err := NewARK(ctx, c.Conn(), asset.LedgerSet("files"), opts)
	must(t, err)
	lb := open(t, b, "files")
	fill(t, lb, 1)
	time.Sleep(1100 * time.Millisecond)
	must(t, a.Compact(ctx))
	again, _ := arkLedger(t, c, "files", 0)
	if again.Len() != 3 {
		t.Fatalf("%d records: another writer's record was forgotten", again.Len())
	}
}
