package restore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
)

var ctx = context.Background()

type store map[chunk.Hash][]byte

func (s store) Get(ctx context.Context, h chunk.Hash) ([]byte, error) {
	b, ok := s[h]
	if !ok {
		return nil, errors.New("no such chunk")
	}
	return b, nil
}

// tree stores files and dirs as a manifest, and returns its hash.
func tree(t testing.TB, s store, files map[string]string, modes map[string]uint32) chunk.Hash {
	t.Helper()
	var entries []manifest.Entry
	for p, c := range files {
		e := manifest.Entry{Path: p, Kind: manifest.File, Mode: 0o644, Size: int64(len(c))}
		if m, ok := modes[p]; ok {
			e.Mode = m
		}
		chunk.Split(strings.NewReader(c), func(b []byte) error {
			h := chunk.Sum(b)
			s[h] = bytes.Clone(b)
			e.Chunks = append(e.Chunks, h)
			return nil
		})
		entries = append(entries, e)
	}
	for p, m := range modes {
		if _, ok := files[p]; !ok {
			entries = append(entries, manifest.Entry{Path: p, Kind: manifest.Dir, Mode: m})
		}
	}
	raw, err := manifest.Encode(manifest.Manifest{Entries: entries})
	if err != nil {
		t.Fatal(err)
	}
	id := chunk.Sum(raw)
	s[id] = raw
	return id
}

// roomIn is a clean room's path in a test's directory, removed after, read-only
// directories and all.
func roomIn(t *testing.T) string {
	room := filepath.Join(t.TempDir(), "room")
	t.Cleanup(func() { removeAll(room) })
	return room
}

func files() (map[string]string, map[string]uint32) {
	return map[string]string{"a.txt": "alpha", "docs/b.txt": strings.Repeat("bravo ", 300000), "docs/ro/c.txt": "charlie", "secret": "s"},
		map[string]uint32{"docs": 0o750, "docs/ro": 0o500, "empty": 0o700, "secret": 0o400}
}

func TestACleanRoomIsTheTree(t *testing.T) {
	s := store{}
	fs, modes := files()
	id := tree(t, s, fs, modes)
	room := roomIn(t)
	r, err := CleanRoom(ctx, s, id, room)
	if err != nil {
		t.Fatal(err)
	}
	if r.Tree != id || r.Files != 4 {
		t.Fatalf("%+v", r)
	}
	for p, c := range fs {
		b, err := os.ReadFile(filepath.Join(room, p))
		if err != nil || string(b) != c {
			t.Errorf("%s: %v", p, err)
		}
	}
	if fi, _ := os.Stat(filepath.Join(room, "docs/ro")); fi.Mode().Perm() != 0o500 {
		t.Errorf("docs/ro is %o", fi.Mode().Perm())
	}
	// Again, over what the first left: the same.
	if r, err := CleanRoom(ctx, s, id, room); err != nil || r.Tree != id {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestAChunkThatIsNotItIsRefused(t *testing.T) {
	s := store{}
	fs, modes := files()
	id := tree(t, s, fs, modes)
	src := Checked(func(ctx context.Context, h chunk.Hash) (io.ReadCloser, error) {
		b := s[h]
		if h != id && len(b) == len("charlie") {
			b = []byte("CHARLIE")
		}
		return io.NopCloser(bytes.NewReader(b)), nil
	})
	if _, err := CleanRoom(ctx, src, id, roomIn(t)); err == nil || !strings.Contains(err.Error(), "not it") {
		t.Fatalf("%v", err)
	}
}

func TestReadingBackFindsWhatIsNotTheTree(t *testing.T) {
	s := store{}
	fs, modes := files()
	id := tree(t, s, fs, modes)
	room := roomIn(t)
	if _, err := CleanRoom(ctx, s, id, room); err != nil {
		t.Fatal(err)
	}
	m, _ := manifest.Decode(s[id])
	os.WriteFile(filepath.Join(room, "a.txt"), []byte("ALPHA"), 0o644)
	if r, err := ReadBack(room, m); err != nil || r.Tree == id {
		t.Errorf("a file changed: %+v %v", r, err)
	}
	os.WriteFile(filepath.Join(room, "a.txt"), []byte("alpha"), 0o644)
	os.WriteFile(filepath.Join(room, "extra"), nil, 0o644)
	if r, err := ReadBack(room, m); err != nil || r.Tree == id {
		t.Errorf("a file added: %+v %v", r, err)
	}
	os.Remove(filepath.Join(room, "extra"))
	os.Symlink("/etc/passwd", filepath.Join(room, "link"))
	if _, err := ReadBack(room, m); err == nil {
		t.Error("a symlink read back")
	}
	os.Remove(filepath.Join(room, "link"))
	os.Chmod(filepath.Join(room, "docs"), 0o755)
	if _, err := ReadBack(room, m); err == nil {
		t.Error("a directory's mode changed")
	}
}

func TestCutoverFinishesAfterACrash(t *testing.T) {
	dir := t.TempDir()
	p, err := PathsFor(filepath.Join(dir, "docs"), "0a1b")
	if err != nil {
		t.Fatal(err)
	}
	os.Mkdir(p.Target, 0o755)
	os.WriteFile(filepath.Join(p.Target, "x"), []byte("old"), 0o644)
	os.Mkdir(p.Room, 0o755)
	os.WriteFile(filepath.Join(p.Room, "x"), []byte("new"), 0o644)
	crashAt = func(step int) error { return errors.New("crash") }
	if err := Cutover(p); err == nil {
		t.Fatal("no crash")
	}
	crashAt = func(int) error { return nil }
	if _, err := os.Stat(p.Target); err == nil {
		t.Fatal("the target is there between the renames")
	}
	for range 2 {
		if err := Cutover(p); err != nil {
			t.Fatal(err)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(p.Target, "x")); string(b) != "new" {
		t.Errorf("the target holds %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(p.Old, "x")); string(b) != "old" {
		t.Errorf("the old tree holds %q", b)
	}
	// No clean room, no cutover.
	q, _ := PathsFor(filepath.Join(dir, "other"), "0a1b")
	os.Mkdir(q.Target, 0o755)
	if err := Cutover(q); err == nil {
		t.Error("a cutover with no clean room")
	}
}

func TestPathsAreSiblingsNamedForTheRecovery(t *testing.T) {
	p, err := PathsFor("/home/v/docs/", "ab12")
	if err != nil || p.Room != "/home/v/.docs.haven-room-ab12" || p.Old != "/home/v/.docs.haven-old-ab12" || p.Target != "/home/v/docs" {
		t.Errorf("%+v %v", p, err)
	}
	for _, bad := range [][2]string{{"/home/v/docs", "../x"}, {"/home/v/docs", ""}, {"docs", "ab"}, {"/", "ab"}} {
		if _, err := PathsFor(bad[0], bad[1]); err == nil {
			t.Errorf("%q", bad)
		}
	}
}

// A clean room cut short, as by an agent stopped while writing it, is written
// again from nothing.
func TestACleanRoomCutShortIsWrittenAgain(t *testing.T) {
	s := store{}
	fs, modes := files()
	id := tree(t, s, fs, modes)
	room := roomIn(t)
	var n atomic.Int32
	failing := Checked(func(ctx context.Context, h chunk.Hash) (io.ReadCloser, error) {
		if n.Add(1) > 3 {
			return nil, errors.New("stopped")
		}
		return io.NopCloser(bytes.NewReader(s[h])), nil
	})
	if _, err := CleanRoom(ctx, failing, id, room); err == nil {
		t.Fatal("no error")
	}
	if _, err := os.Stat(room); err != nil {
		t.Fatalf("nothing was written: %v", err)
	}
	if r, err := CleanRoom(ctx, s, id, room); err != nil || r.Tree != id {
		t.Fatalf("%+v %v", r, err)
	}
}

// Whatever the target and the id, a recovery's directories are hidden siblings of
// the target, never the target or anywhere else.
func FuzzPathsFor(f *testing.F) {
	for _, s := range [][2]string{{"/home/v/docs", "ab12"}, {"/home/v/docs/", "00"}, {"/a/../b", "ff"}, {"/", "ab"}, {"docs", "ab"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, target, id string) {
		p, err := PathsFor(target, id)
		if err != nil {
			return
		}
		for _, d := range []string{p.Room, p.Old} {
			if filepath.Dir(d) != filepath.Dir(p.Target) || d == p.Target || !strings.HasPrefix(filepath.Base(d), ".") || strings.Contains(filepath.Base(d), "/") {
				t.Fatalf("%q %q: %+v", target, id, p)
			}
		}
		if p.Room == p.Old {
			t.Fatalf("%+v", p)
		}
	})
}
