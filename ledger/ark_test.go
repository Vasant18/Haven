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
	b, err := NewARK(ctx, c.Conn(), asset.LedgerSet(name), lock)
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
	// Each record is its own backup in the set, numbered by its file count.
	bs, err := c.Meta.Backups(ctx, asset.LedgerSet("files"))
	must(t, err)
	if len(bs) != 6 {
		t.Fatalf("%d backups in the set", len(bs))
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
	l, _ := arkLedger(t, c, "files", 24*time.Hour)
	fill(t, l, 2)
	bs, err := c.Meta.Backups(ctx, asset.LedgerSet("files"))
	must(t, err)
	for _, b := range bs {
		if b.LockUntil.Before(time.Now().Add(23 * time.Hour)) {
			t.Errorf("backup %s is locked until %v", b.ID, b.LockUntil)
		}
		if err := c.Meta.Forget(ctx, b.Set, b.ID); !errors.Is(err, meta.ErrLocked) {
			t.Errorf("forgetting a ledger record: %v", err)
		}
	}
	if err := c.Meta.SetPolicy(ctx, asset.LedgerSet("files"), meta.Policy{Lock: time.Hour}); err == nil {
		t.Error("the ledger's lock was shortened")
	}
	// Asking for a shorter lock when opening leaves the longer one.
	_, _ = arkLedger(t, c, "files", time.Hour)
	pols, err := c.Meta.Policies(ctx)
	must(t, err)
	if pols[asset.LedgerSet("files")].Lock != 24*time.Hour {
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
	_, err = c.Conn().Commit(ctx, asset.LedgerSet("files"), []manifest.Entry{{Path: recordPath(r.Seq), Kind: manifest.File, Mode: 0o400, Size: int64(len(line)), Chunks: []chunk.Hash{lh}}},
		map[chunk.Hash][]byte{lh: line}, int(r.Seq), int64(len(line)))
	must(t, err)
	if _, err := Open(ctx, mustARK(t, c, "files"), "files"); !errors.Is(err, ErrForked) {
		t.Fatalf("a forked ledger opened: %v", err)
	}
	if err := a.Refresh(ctx); !errors.Is(err, ErrForked) {
		t.Fatalf("a refresh took a fork: %v", err)
	}
}

func mustARK(t *testing.T, c *arktest.Cluster, name string) *ARK {
	t.Helper()
	b, err := NewARK(ctx, c.Conn(), asset.LedgerSet(name), 0)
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
			}, map[chunk.Hash][]byte{lh: ln, eh: []byte("x")}, 1, "evidence x of record 2 in the backup of record 1"}
		},
		"two records in one backup": func(t *testing.T, c *arktest.Cluster) commit {
			ln := line(t)
			lh := chunk.Sum(ln)
			return commit{[]manifest.Entry{
				{Path: recordPath(1), Kind: manifest.File, Mode: 0o400, Size: int64(len(ln)), Chunks: []chunk.Hash{lh}},
				{Path: recordPath(2), Kind: manifest.File, Mode: 0o400, Size: int64(len(ln)), Chunks: []chunk.Hash{lh}},
			}, map[chunk.Hash][]byte{lh: ln}, 2, "two records in one backup"}
		},
		"a record path spelled another way": func(t *testing.T, c *arktest.Cluster) commit {
			ln := line(t)
			lh := chunk.Sum(ln)
			return commit{[]manifest.Entry{{Path: "r/1", Kind: manifest.File, Mode: 0o400, Size: int64(len(ln)), Chunks: []chunk.Hash{lh}}},
				map[chunk.Hash][]byte{lh: ln}, 1, `an entry "r/1" that is not a record`}
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			c := arktest.New(t, 3, arktest.Options{})
			cm := build(t, c)
			if cm.entries != nil {
				_, err := c.Conn().Commit(ctx, asset.LedgerSet("files"), cm.entries, cm.data, cm.files, 1)
				must(t, err)
			}
			_, err := Open(ctx, mustARK(t, c, "files"), "files")
			if err == nil || !strings.Contains(err.Error(), cm.why) {
				t.Fatalf("opened, or refused for another reason than %q: %v", cm.why, err)
			}
		})
	}
}
