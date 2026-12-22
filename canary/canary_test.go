package canary

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/ark/chunk"
	"github.com/Vasant18/ark/manifest"
	"github.com/Vasant18/haven/measure"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

var secret = bytes.Repeat([]byte{7}, SecretSize)

func none(string) bool { return false }

func TestBaitsAreTheSameEachTimeAndLookLikeFiles(t *testing.T) {
	a, b := Make(secret, "docs", 12), Make(secret, "docs", 12)
	if len(a) != 12 {
		t.Fatal(len(a))
	}
	names := map[string]bool{}
	for i := range a {
		if a[i].Name != b[i].Name || !bytes.Equal(a[i].Content, b[i].Content) {
			t.Fatal("two calls made different baits")
		}
		if names[a[i].Name] {
			t.Errorf("the name %s twice", a[i].Name)
		}
		names[a[i].Name] = true
		c := a[i].Content
		if len(c) < 1000 || len(c) >= chunk.Min {
			t.Errorf("%s is %d bytes", a[i].Name, len(c))
		}
		if measure.Random(c) || measure.Random(c[:min(len(c), measure.Sample)]) {
			t.Errorf("%s looks random already (entropy %.2f)", a[i].Name, measure.Entropy(c))
		}
		if !strings.ContainsAny(a[i].Name[:1], "!_0") {
			t.Errorf("%s does not sort early", a[i].Name)
		}
	}
	if other := Make(secret, "photos", 12); other[0].Name == a[0].Name && bytes.Equal(other[0].Content, a[0].Content) {
		t.Error("another asset got the same baits")
	}
	if other := Make(bytes.Repeat([]byte{8}, SecretSize), "docs", 12); bytes.Equal(other[0].Content, a[0].Content) {
		t.Error("another secret made the same baits")
	}
}

func tree(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	for _, p := range []string{"reports/q1.txt", "photos/x.jpg", ".git/HEAD", "node_modules/a.js", "notes.txt"} {
		must(t, os.MkdirAll(filepath.Join(dir, filepath.Dir(p)), 0o755))
		must(t, os.WriteFile(filepath.Join(dir, p), []byte("x"), 0o644))
	}
	root, err := os.OpenRoot(dir)
	must(t, err)
	t.Cleanup(func() { root.Close() })
	return root, dir
}

func TestPlantSpreadsBaitsAndIsIdempotent(t *testing.T) {
	root, dir := tree(t)
	excluded := func(rel string) bool { return rel == "node_modules" }
	baits := Make(secret, "docs", 6)
	got, err := Plant(root, excluded, baits)
	must(t, err)
	var dirs []string
	for _, p := range got {
		dirs = append(dirs, filepath.Dir(p.Path))
		b, err := os.ReadFile(filepath.Join(dir, p.Path))
		must(t, err)
		if chunk.Sum(b) != p.Hash || int64(len(b)) != p.Size {
			t.Errorf("%s on disk is not what Plant reports", p.Path)
		}
	}
	if want := []string{".", "photos", "reports", ".", "photos", "reports"}; !slices.Equal(dirs, want) {
		t.Errorf("planted in %v, want %v", dirs, want)
	}
	again, err := Plant(root, excluded, baits)
	must(t, err)
	if !slices.Equal(again, got) {
		t.Errorf("a second plant: %v", again)
	}
	// A file of a bait's name that is someone's own is never overwritten.
	must(t, os.WriteFile(filepath.Join(dir, got[0].Path), []byte("mine"), 0o644))
	if _, err := Plant(root, excluded, baits); err == nil {
		t.Error("a bait was planted over another file")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, got[0].Path)); string(b) != "mine" {
		t.Errorf("the file is now %q", b)
	}
	for _, name := range []string{"../escape.txt", "photos/inside.txt", "a\\b.txt", ".."} {
		if _, err := Plant(root, none, []Bait{{Name: name, Content: []byte("x")}}); err == nil {
			t.Errorf("a bait named %q was planted", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "photos/inside.txt")); err == nil {
		t.Error("a bait named with a directory was planted in it")
	}
}

func TestFindLooksForNameAndContents(t *testing.T) {
	baits := Make(secret, "docs", 3)
	entry := func(p string, content []byte) manifest.Entry {
		e := manifest.Entry{Path: p, Kind: manifest.File, Mode: 0o644, Size: int64(len(content))}
		if len(content) > 0 {
			e.Chunks = []chunk.Hash{chunk.Sum(content)}
		}
		return e
	}
	m := manifest.Manifest{Entries: []manifest.Entry{
		entry(baits[0].Name, baits[0].Content),
		entry("sub/"+baits[1].Name, baits[1].Content),
		entry("sub/"+baits[2].Name, append(bytes.Clone(baits[2].Content[:100]), make([]byte, len(baits[2].Content)-100)...)),
		entry("elsewhere/"+baits[0].Name, baits[0].Content),
		entry("unrelated.txt", baits[1].Content),
	}}
	got := Find(m, baits)
	var paths []string
	for _, p := range got {
		paths = append(paths, p.Path)
	}
	if want := []string{baits[0].Name, "sub/" + baits[1].Name, "elsewhere/" + baits[0].Name}; !slices.Equal(paths, want) {
		t.Errorf("found %v, want %v", paths, want)
	}
}
