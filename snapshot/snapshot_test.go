package snapshot

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/client"
	"github.com/Vasant18/haven/asset"
	"github.com/Vasant18/haven/canary"
	"github.com/Vasant18/haven/internal/arktest"
)

var ctx = context.Background()

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, dir, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(dir, rel)
	must(t, os.MkdirAll(filepath.Dir(p), 0o755))
	must(t, os.WriteFile(p, data, 0o644))
}

func text(n int) []byte {
	return bytes.Repeat([]byte("Minutes of the meeting: the budget was approved, the audit is due on Friday.\n"), n)
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

type fixture struct {
	c     *arktest.Cluster
	dir   string
	state string
	a     asset.Asset
}

func setup(t *testing.T) *fixture {
	t.Helper()
	c := arktest.New(t, 3, arktest.Options{})
	dir := filepath.Join(t.TempDir(), "docs")
	write(t, dir, "notes.txt", text(100))
	write(t, dir, "reports/q1.txt", text(400))
	write(t, dir, "reports/q2.txt", text(300))
	write(t, dir, "photos/cat.jpg", random(300<<10))
	write(t, dir, "big/data.bin", append(text(20000), random(2<<20)...))
	a := asset.Asset{Name: "docs", Host: "laptop", Path: dir}.WithDefaults()
	must(t, a.Check())
	return &fixture{c: c, dir: dir, state: t.TempDir(), a: a}
}

func (f *fixture) take(t *testing.T, o Options) Result {
	t.Helper()
	o.Asset, o.Host = f.a, "laptop"
	if o.State == "" {
		o.State = f.state
	}
	r, err := Take(ctx, o, f.c.Conn())
	must(t, err)
	return r
}

// restore reads a snapshot back from ARK into a new directory.
func (f *fixture) restore(t *testing.T, id chunk.Hash) string {
	t.Helper()
	cl, err := f.c.Conn().Chunks(ctx)
	must(t, err)
	out := filepath.Join(t.TempDir(), "restored")
	must(t, client.Get(ctx, cl, id, out))
	return out
}

func same(t *testing.T, a, b string) {
	t.Helper()
	list := func(root string) map[string]string {
		m := map[string]string{}
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				b, _ := os.ReadFile(p)
				rel, _ := filepath.Rel(root, p)
				m[rel] = string(chunk.Sum(b).String())
			}
			return nil
		})
		return m
	}
	la, lb := list(a), list(b)
	for k, v := range la {
		if lb[k] != v {
			t.Errorf("%s differs or is missing", k)
		}
	}
	for k := range lb {
		if _, ok := la[k]; !ok {
			t.Errorf("%s should not be there", k)
		}
	}
}

func TestASnapshotIsCommittedAndRestoresTheTree(t *testing.T) {
	f := setup(t)
	r := f.take(t, Options{})
	bs, err := f.c.Meta.Backups(ctx, "haven/docs")
	must(t, err)
	if len(bs) != 1 || bs[0].ID != r.ID || bs[0].Files != 5 || bs[0].Files != r.Report.Files {
		t.Fatalf("%+v %+v", bs, r.Report)
	}
	if !r.Report.First || r.Read != 5 || r.Reused != 0 || !r.Report.FullRead || r.Report.Snapshot != r.ID || r.Report.Host != "laptop" {
		t.Errorf("%+v", r)
	}
	same(t, f.dir, f.restore(t, r.ID))
}

// An unchanged tree is not read again, and makes the same backup.
func TestAnUnchangedTreeComesFromTheCache(t *testing.T) {
	f := setup(t)
	first := f.take(t, Options{})
	second := f.take(t, Options{})
	if second.Read != 0 || second.Reused != 5 || second.Sent != 0 || second.ID != first.ID {
		t.Errorf("read %d, reused %d, sent %d, same id %v", second.Read, second.Reused, second.Sent, second.ID == first.ID)
	}
	if second.Report.First || len(second.Report.Changes) != 0 || second.Report.FullRead || second.Report.Previous != first.ID || !first.Report.Previous.IsZero() {
		t.Errorf("%+v", second.Report)
	}
	// Every FullEvery-th snapshot reads everything.
	third := f.take(t, Options{FullEvery: 3})
	fourth := f.take(t, Options{FullEvery: 3})
	if third.Read != 0 || fourth.Read != 5 || !fourth.Report.FullRead || fourth.ID != first.ID {
		t.Errorf("third read %d, fourth read %d (full %v)", third.Read, fourth.Read, fourth.Report.FullRead)
	}
}

func TestTheReportSaysWhatChanged(t *testing.T) {
	f := setup(t)
	write(t, f.dir, "photos/dog.jpg", random(100<<10))
	f.take(t, Options{})
	// A photo saved again is random as it was: not a file that became random.
	write(t, f.dir, "photos/dog.jpg", random(100<<10))
	// An edit, an encryption, a new file, a deletion and a move.
	write(t, f.dir, "notes.txt", append(text(100), []byte("one more line\n")...))
	write(t, f.dir, "reports/q1.txt", random(len(text(400))))
	write(t, f.dir, "reports/q3.txt", text(50))
	must(t, os.Remove(filepath.Join(f.dir, "reports/q2.txt")))
	must(t, os.Rename(filepath.Join(f.dir, "photos/cat.jpg"), filepath.Join(f.dir, "photos/kitten.jpg")))
	r := f.take(t, Options{})
	rep := r.Report
	if rep.Added != 1 || rep.Modified != 3 || rep.Deleted != 1 || rep.Renamed != 1 || rep.BecameRandom != 1 {
		t.Errorf("added %d modified %d deleted %d renamed %d random %d", rep.Added, rep.Modified, rep.Deleted, rep.Renamed, rep.BecameRandom)
	}
	got := map[string]Change{}
	for _, c := range rep.Changes {
		got[c.Path] = c
	}
	if c := got["reports/q1.txt"]; c.Kind != "modified" || !c.Random || c.WasRandom || c.Entropy < 7.9 {
		t.Errorf("the encrypted file: %+v", c)
	}
	if c := got["notes.txt"]; c.Kind != "modified" || c.Random {
		t.Errorf("the edited file: %+v", c)
	}
	if c := got["photos/kitten.jpg"]; c.Kind != "renamed" || c.From != "photos/cat.jpg" || !c.Random || !c.WasRandom {
		t.Errorf("the moved photo: %+v", c)
	}
	if c := got["reports/q2.txt"]; c.Kind != "deleted" || c.OldSize == 0 {
		t.Errorf("the deleted file: %+v", c)
	}
	if c := got["reports/q3.txt"]; c.Kind != "added" {
		t.Errorf("the new file: %+v", c)
	}
	if c := got["photos/dog.jpg"]; c.Kind != "modified" || !c.Random || !c.WasRandom {
		t.Errorf("the photo saved again: %+v", c)
	}
	if r.Read != 5 || r.Reused != 1 {
		t.Errorf("read %d, reused %d: only the changed files should be read", r.Read, r.Reused)
	}
	same(t, f.dir, f.restore(t, r.ID))
}

// Rewriting a file to the same size and setting its modification time back does
// not hide the change: the change time moved.
func TestPuttingTheModificationTimeBackDoesNotHideAChange(t *testing.T) {
	f := setup(t)
	p := filepath.Join(f.dir, "reports/q1.txt")
	info, err := os.Stat(p)
	must(t, err)
	f.take(t, Options{})
	old, _ := os.ReadFile(p)
	enc := random(len(old))
	time.Sleep(20 * time.Millisecond)
	must(t, os.WriteFile(p, enc, 0o644))
	must(t, os.Chtimes(p, info.ModTime(), info.ModTime()))
	r := f.take(t, Options{})
	if r.Read != 1 || r.Report.Modified != 1 || r.Report.BecameRandom != 1 {
		t.Fatalf("read %d, report %+v", r.Read, r.Report)
	}
	restored := f.restore(t, r.ID)
	if b, _ := os.ReadFile(filepath.Join(restored, "reports/q1.txt")); !bytes.Equal(b, enc) {
		t.Error("the snapshot holds the old contents")
	}
}

// A chunk the cluster has lost since the last snapshot is not taken on trust from
// the cache: the file is read again.
func TestAChunkTheClusterLostIsSentAgain(t *testing.T) {
	f := setup(t)
	r1 := f.take(t, Options{})
	cl, _ := f.c.Conn().Chunks(ctx)
	m, err := client.Open(ctx, cl, r1.ID)
	must(t, err)
	var lost chunk.Hash
	for _, e := range m.Entries {
		if e.Path == "reports/q1.txt" {
			lost = e.Chunks[0]
		}
	}
	for _, n := range f.c.Nodes {
		n.Store.Drop(lost)
	}
	if f.c.Held(lost) != 0 {
		t.Fatal("the chunk is still held")
	}
	r2 := f.take(t, Options{})
	if r2.Read != 1 || r2.Sent != 1 || r2.ID != r1.ID {
		t.Errorf("read %d, sent %d", r2.Read, r2.Sent)
	}
	if f.c.Held(lost) < 2 {
		t.Errorf("the chunk is on %d nodes", f.c.Held(lost))
	}
}

func TestExclusionsLinksAndTheAgentsOwnDirectoryAreLeftOut(t *testing.T) {
	f := setup(t)
	f.a.Policy.Exclude = []string{"big", "*.tmp"}
	write(t, f.dir, "scratch.tmp", text(3))
	write(t, f.dir, "outside/secret.txt", []byte("x"))
	must(t, os.Symlink("/etc", filepath.Join(f.dir, "etc-link")))
	must(t, os.Symlink(filepath.Join(f.dir, "outside"), filepath.Join(f.dir, "reports/link")))
	own := filepath.Join(f.dir, ".haven-agent")
	r := f.take(t, Options{State: own})
	restored := f.restore(t, r.ID)
	for _, p := range []string{"big/data.bin", "scratch.tmp", "etc-link", "reports/link", ".haven-agent/cache/docs.json"} {
		if _, err := os.Lstat(filepath.Join(restored, p)); err == nil {
			t.Errorf("%s is in the snapshot", p)
		}
	}
	if !slices.Contains(r.Report.Skipped, "etc-link") || r.Report.SkipCount != 2 {
		t.Errorf("skipped %v (%d)", r.Report.Skipped, r.Report.SkipCount)
	}
	if _, err := os.Stat(filepath.Join(own, "cache", "docs.json")); err != nil {
		t.Error("the cache was not written in the agent's directory")
	}
	// An asset inside the agent's directory is refused.
	if _, err := Take(ctx, Options{Asset: f.a, State: filepath.Dir(f.dir)}, f.c.Conn()); err == nil {
		t.Error("an asset inside the agent's directory was snapshotted")
	}
	// A file excluded since is gone from the snapshot, and reported deleted, as the
	// control plane will see it in ARK.
	f.a.Policy.Exclude = append(f.a.Policy.Exclude, "photos")
	r2 := f.take(t, Options{State: own})
	if r2.Report.Deleted != 1 || r2.Report.Changes[0].Path != "photos/cat.jpg" {
		t.Errorf("%+v", r2.Report.Changes)
	}
}

func TestCanariesArePlantedAndGoInTheSnapshot(t *testing.T) {
	f := setup(t)
	baits := canary.Make(bytes.Repeat([]byte{1}, 32), "docs", 4)
	r := f.take(t, Options{Baits: baits})
	if len(r.Report.Planted) != 4 {
		t.Fatalf("%+v", r.Report.Planted)
	}
	cl, _ := f.c.Conn().Chunks(ctx)
	m, err := client.Open(ctx, cl, r.ID)
	must(t, err)
	found := canary.Find(m, baits)
	if len(found) != 4 {
		t.Fatalf("found %v in the snapshot", found)
	}
	for i, p := range found {
		if !slices.Contains(r.Report.Planted, p) {
			t.Errorf("canary %d at %s is not where the report says", i, p.Path)
		}
	}
	var dirs []string
	for _, p := range r.Report.Planted {
		dirs = append(dirs, filepath.Dir(p.Path))
	}
	slices.Sort(dirs)
	if want := []string{".", "big", "photos", "reports"}; !slices.Equal(dirs, want) {
		t.Errorf("planted in %v", dirs)
	}
	// Planting again changes nothing.
	r2 := f.take(t, Options{Baits: baits})
	if r2.ID != r.ID {
		t.Error("a second planting changed the tree")
	}
}

func TestAFileChangingDuringTheWalkIsNotReadFromSomewhereElse(t *testing.T) {
	f := setup(t)
	f.take(t, Options{})
	// A directory swapped for a link to outside the tree between snapshots.
	outside := t.TempDir()
	write(t, outside, "q1.txt", []byte("not the asset's"))
	must(t, os.RemoveAll(filepath.Join(f.dir, "reports")))
	must(t, os.Symlink(outside, filepath.Join(f.dir, "reports")))
	r := f.take(t, Options{})
	restored := f.restore(t, r.ID)
	if b, err := os.ReadFile(filepath.Join(restored, "reports/q1.txt")); err == nil {
		t.Errorf("the snapshot followed a link out of the tree: %q", b)
	}
	if r.Report.Deleted != 2 {
		t.Errorf("%+v", r.Report)
	}
}

func TestALostOrForeignCacheMeansReadingEverything(t *testing.T) {
	f := setup(t)
	f.take(t, Options{})
	p := filepath.Join(f.state, "cache", "docs.json")
	b, _ := os.ReadFile(p)
	must(t, os.WriteFile(p, bytes.Replace(b, []byte(`"asset":"docs"`), []byte(`"asset":"other"`), 1), 0o600))
	if r := f.take(t, Options{}); r.Read != 5 || !r.Report.First {
		t.Errorf("a foreign cache: read %d", r.Read)
	}
	must(t, os.WriteFile(p, []byte("not json"), 0o600))
	if r := f.take(t, Options{}); r.Read != 5 {
		t.Errorf("a broken cache: read %d", r.Read)
	}
	must(t, os.WriteFile(p, bytes.Replace(b, []byte(`"notes.txt"`), []byte(`"../notes.txt"`), 1), 0o600))
	if r := f.take(t, Options{}); r.Read != 5 {
		t.Errorf("a cache with a path out of the tree: read %d", r.Read)
	}
	if strings.Contains(string(b), f.dir+"/") {
		t.Error("the cache holds absolute paths of files")
	}
}

// Built with a put-only token, as an agent does: the chunks are stored, nothing is
// committed, and the stat cache waits until the snapshot is.
func TestASnapshotBuiltWithAPutOnlyTokenCommitsNothing(t *testing.T) {
	f := setup(t)
	o := Options{Asset: f.a, State: f.state, Host: "laptop"}
	r, err := Build(ctx, o, f.c.PutOnly())
	must(t, err)
	if r.Sent == 0 || chunk.Sum(r.Manifest) != r.ID || r.Files != 5 {
		t.Fatalf("%+v", r)
	}
	if bs, _ := f.c.Meta.Backups(ctx, "haven/docs"); len(bs) != 0 {
		t.Fatal("Build committed a backup")
	}
	if _, err := os.Stat(filepath.Join(f.state, "cache", "docs.json")); err == nil {
		t.Fatal("the stat cache was saved before the snapshot was committed")
	}
	// Committed by whoever holds the cluster token, the snapshot restores.
	cl, _ := f.c.Conn().Chunks(ctx)
	must(t, cl.Put(ctx, r.ID, r.Manifest))
	same(t, f.dir, f.restore(t, r.ID))
	must(t, r.Keep())
	again, err := Build(ctx, o, f.c.PutOnly())
	must(t, err)
	if again.Read != 0 || again.ID != r.ID {
		t.Errorf("after Keep: read %d", again.Read)
	}
}
