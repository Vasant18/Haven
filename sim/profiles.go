package sim

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"math/rand/v2"
	"path"
	"strings"
	"time"
)

// Profile is a kind of directory and the way it changes between snapshots. Its
// honest work goes on during an attack, on whatever the attack has left.
type Profile struct {
	Name string
	Says string
	// Every is the time between snapshots.
	Every time.Duration
	// Build fills an empty tree.
	Build func(t *Tree, seed uint64)
	// Step is one interval's honest change; i counts the snapshots.
	Step func(t *Tree, r *rand.Rand, i int)
	// Exclude is what the asset leaves out of its snapshots, as its policy would.
	Exclude []string
}

// Gzip is b compressed as a program would.
func Gzip(b []byte) []byte {
	var w bytes.Buffer
	z, _ := gzip.NewWriterLevel(&w, gzip.DefaultCompression)
	z.Write(b)
	z.Close()
	return w.Bytes()
}

// pick is one of ps that is not a canary: people and programs leave those alone.
func pick(r *rand.Rand, ps []string) string {
	var ok []string
	for _, p := range ps {
		if !canaryLike(p) {
			ok = append(ok, p)
		}
	}
	return ok[r.IntN(len(ok))]
}

// Profiles is every workload, by name.
var Profiles = []Profile{office, developer, media, server}

var office = Profile{
	Name:  "office",
	Says:  "documents edited, written and filed away; photos saved again; archives downloaded",
	Every: time.Hour,
	Build: func(t *Tree, seed uint64) {
		for i := range 80 {
			t.Set(fmt.Sprintf("docs/report-%02d.txt", i), Text(seed+uint64(i), 2000+i*400))
		}
		for i := range 30 {
			t.Set(fmt.Sprintf("sheets/ledger-%02d.csv", i), csv(seed+100+uint64(i), 40+i*5))
		}
		for i := range 20 {
			t.Set(fmt.Sprintf("photos/img-%03d.jpg", i), Photo(seed+200+uint64(i), 150<<10))
		}
		for i := range 3 {
			t.Set(fmt.Sprintf("mail/folder-%d.mbox", i), Text(seed+300+uint64(i), 1500<<10))
		}
	},
	Step: func(t *Tree, r *rand.Rand, i int) {
		docs := t.Paths("docs/")
		for range 4 {
			p := pick(r, docs)
			b, _ := t.Get(p)
			t.Set(p, append(bytes.Clone(b), Text(r.Uint64(), 300)...))
		}
		t.Set(fmt.Sprintf("docs/new-%04d.md", i), Text(r.Uint64(), 1500+r.IntN(3000)))
		p := pick(r, t.Paths("sheets/"))
		b, _ := t.Get(p)
		t.Set(p, append(bytes.Clone(b), csv(r.Uint64(), 3)...))
		t.Set(pick(r, t.Paths("photos/")), Photo(r.Uint64(), 150<<10))
		box := pick(r, t.Paths("mail/"))
		b, _ = t.Get(box)
		t.Set(box, append(bytes.Clone(b), Text(r.Uint64(), 20<<10)...))
		if i%3 == 0 {
			t.Set(fmt.Sprintf("downloads/archive-%04d.zip", i), Zip(r.Uint64(), 400<<10))
		}
		if i%4 == 1 && len(docs) > 40 {
			t.Delete(pick(r, docs))
		}
		if i%5 == 2 {
			p := pick(r, t.Paths("docs/"))
			b, _ := t.Get(p)
			t.Delete(p)
			t.Set("filed/"+path.Base(p), b)
		}
	},
}

func csv(seed uint64, rows int) []byte {
	r := rand.New(rand.NewPCG(seed, 3))
	var b strings.Builder
	b.WriteString("date,reference,party,amount,status\n")
	for range rows {
		fmt.Fprintf(&b, "2026-%02d-%02d,REF-%05d,%s,%d.%02d,%s\n", 1+r.IntN(12), 1+r.IntN(28), r.IntN(100000),
			words[r.IntN(len(words))], r.IntN(90000), r.IntN(100), []string{"paid", "due", "pending"}[r.IntN(3)])
	}
	return []byte(b.String())
}

var developer = Profile{
	Name:  "developer",
	Says:  "a source tree edited, and every snapshot a build that replaces a hundred compressed artifacts, which the asset leaves out",
	Every: time.Hour,
	// Build output is left out of snapshots, as it should be: a clean build would
	// otherwise take a canary with it.
	Exclude: []string{"build"},
	Build: func(t *Tree, seed uint64) {
		for i := range 150 {
			t.Set(fmt.Sprintf("src/pkg%02d/file%d.go", i/10, i%10), Source(seed+uint64(i), 1500+(i%17)*400))
		}
		build(t, 0, seed)
		t.Set(".git/objects/pack/pack-0000.pack", Pack(seed+999, 2<<20))
	},
	Step: func(t *Tree, r *rand.Rand, i int) {
		src := t.Paths("src/")
		for range 5 {
			p := pick(r, src)
			b, _ := t.Get(p)
			t.Set(p, append(bytes.Clone(b), Source(r.Uint64(), 400)...))
		}
		if i%7 == 0 {
			t.Set(fmt.Sprintf("src/pkg%02d/new%d.go", r.IntN(15), i), Source(r.Uint64(), 2000))
		}
		build(t, i, r.Uint64())
		if i%6 == 0 {
			for _, p := range t.Paths(".git/objects/pack/") {
				t.Delete(p)
			}
			t.Set(fmt.Sprintf(".git/objects/pack/pack-%04d.pack", i), Pack(r.Uint64(), 2<<20))
		}
	},
}

// build replaces the build's outputs: a hundred object files, compressed.
func build(t *Tree, round int, seed uint64) {
	for _, p := range t.Paths("build/") {
		t.Delete(p)
	}
	for k := range 100 {
		t.Set(fmt.Sprintf("build/obj-%04d-%03d.o.gz", round, k), Gzip(Source(seed+uint64(k), 3000)))
	}
}

var media = Profile{
	Name:  "media",
	Says:  "a photo library that grows by an import each snapshot, and is pruned now and then",
	Every: time.Hour,
	Build: func(t *Tree, seed uint64) {
		for i := range 200 {
			t.Set(fmt.Sprintf("library/2026/%02d/img-%04d.jpg", 1+i/20, i), Photo(seed+uint64(i), 100<<10+(i%7)<<10))
		}
		t.Set("library/album.json", Text(seed+5000, 4000))
	},
	Step: func(t *Tree, r *rand.Rand, i int) {
		for k := range 10 {
			t.Set(fmt.Sprintf("library/2026/12/import-%04d-%02d.jpg", i, k), Photo(r.Uint64(), 100<<10))
		}
		if i%4 == 0 {
			ps := t.Paths("library/2026/")
			t.Delete(pick(r, ps))
			t.Delete(pick(r, ps))
		}
		b, _ := t.Get("library/album.json")
		t.Set("library/album.json", append(bytes.Clone(b), Text(r.Uint64(), 200)...))
	},
}

var server = Profile{
	Name:  "server",
	Says:  "a log that grows and is rotated into gzip twice a day, a database rewritten a page at a time, configuration",
	Every: time.Hour,
	Build: func(t *Tree, seed uint64) {
		t.Set("logs/app.log", logLines(seed, 200))
		t.Set("db/data.db", Text(seed+1, 3<<20))
		for i := range 20 {
			t.Set(fmt.Sprintf("etc/conf-%02d.yaml", i), Text(seed+10+uint64(i), 800))
		}
	},
	Step: func(t *Tree, r *rand.Rand, i int) {
		b, _ := t.Get("logs/app.log")
		b = append(bytes.Clone(b), logLines(r.Uint64(), 150)...)
		if i%12 == 0 {
			t.Set(fmt.Sprintf("logs/app-%04d.log.gz", i), Gzip(b))
			b = logLines(r.Uint64(), 10)
		}
		t.Set("logs/app.log", b)
		// The database goes on being written, where an attack has left it.
		if db, ok := t.Get("db/data.db"); ok && len(db) > 65536 {
			db = bytes.Clone(db)
			at := r.IntN(len(db) - 65536)
			copy(db[at:], Text(r.Uint64(), 65536))
			t.Set("db/data.db", db)
		}
		if i%10 == 3 {
			p := pick(r, t.Paths("etc/"))
			t.Set(p, Text(r.Uint64(), 800))
		}
	},
}

func logLines(seed uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, 4))
	var b strings.Builder
	for range n {
		fmt.Fprintf(&b, "2026-12-23T%02d:%02d:%02dZ INFO GET /api/v1/orders/%d 200 %d ms\n", r.IntN(24), r.IntN(60), r.IntN(60), r.IntN(100000), r.IntN(400))
	}
	return []byte(b.String())
}
